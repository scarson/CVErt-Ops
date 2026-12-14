# DBSC implementation: handoff

Written 2026-12-14 at about 02:45 UTC. The session that ran the DBSC prototype and wrote the implementation plan wrote this before compaction. The same session executes the plan afterwards. Sam asked for that on 2026-12-14; the proposed separate execution session was withdrawn.

Authoritative documents. This handoff summarizes them and points to them; it does not replace them.

- `dev/plans/2026-12-13-dbsc-implementation-plan.md` is **the plan to execute**: 14 tasks, an execution table (order, commit points, review groups), verification command blocks V1 to V12, "Decisions this plan assumes", and a "Code drift" note on PR scarson/CVErt-Ops#314.
- `dev/plans/2026-12-13-session-device-binding-design.md` is the design spike. The plan implements its section "DBSC"; its "Decisions for Sam" table is still unanswered.
- `dev/plans/2026-12-13-dbsc-prototype-results.md` records what Chrome 158 and Edge 159 do: wire syntax in Q2, status-code rules in Q7 and Q8, races in Q9.
- `dev/prototypes/dbsc/` is the prototype test site (its own Go module). `proof.go` is the verification code that Task 6 moves into `internal/auth`.
- `dev/deferred-features.md` §14 covers device binding, and §15 (added with this handoff) the SPA's recovery after a failed refresh.

## Headline state (observed 2026-12-14 at 02:36 UTC)

- `origin/dev` was at `e09d259a` (PR scarson/CVErt-Ops#314 merge, request-context log attributes). It already contained the plan (PR scarson/CVErt-Ops#315, merge `b1f092ab`), the prototype results and the corrected spike (PR scarson/CVErt-Ops#312, merge `61c66f31`).
- Local `dev` was at `99ea2299`, 70 commits behind `origin/dev` and a fast-forward away. It was checked out in Sam's main checkout `C:\Users\Sam\Code\CVErt-Ops`. This session did not touch it.
- This session's worktree `C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\dpop-dbsc-design-spike-09336b` was on branch `claude/dbsc-handoff`, created from `origin/dev` at `e09d259a`, which carries this handoff. The worktree had no `web/dist` and no `web/node_modules`.
- Merged earlier and no longer needed: `claude/dbsc-implementation-plan` (PR #315) and `claude/dbsc-prototype` (PR #312).
- Docker answered (`docker version`: server 29.10.1) with no containers running.
- On the host: Chrome at `C:\Program Files\Google\Chrome\Application\chrome.exe` (158 during the prototype), Edge at `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe` (159), and the toolsmith CDP recorder at `/c/Users/Sam/.local/share/toolsmith/tools/bin/cdp-record`.
- No background jobs, servers or browsers were running.
- Highest migration on `origin/dev`: `000070`. The plan's migrations are `000071` and `000072`.

## What this session produced

- The prototype and its results, with corrections to the design spike, in PR #312.
- The implementation plan in PR #315. It was reviewed once by the author (7 findings), then in three codex `gpt-6.3-astra` rounds in codex session `01a27235-b825-7c91-ba63-1025b2373042` (25, 24 and 9 findings). Every finding was applied, and the third round's fixes were not re-reviewed. No finding disputed the design. Findings kept clustering in text the previous fixes had added, so the last fixes simplified: Task 14 became observational, and the Go tests are the acceptance criteria. The plan's "Plan review record" lists what the implementation's code reviews should check hardest.
- With this handoff: a "Code drift" note in the plan, and deferred-features §15.

## Next: execute the plan here

1. **Ask Sam two things, in one message, before work that depends on them.**
   - (a) Confirm the plan's "Decisions this plan assumes": 10-minute access tokens for bound sessions; refresh tokens retired at confirmation; 401 with a security event and no revocation for a closed session's refresh token; a 7-day idle lifetime renewed by use; no waiting for a second browser engine. Tasks 1, 2, 3, 6, 11 and 12 do not depend on these answers. A different answer changes the constant or branch the plan names.
   - (b) The base for the implementation branch. The plan's prerequisites, and CLAUDE.md "Worktree base branch", say to branch from local `dev`. Local `dev` lacks the plan and is checked out in Sam's main checkout. Either Sam fast-forwards it there, or he allows branching from `origin/dev`. Branching from `origin/dev` without his yes would break the CLAUDE.md rule, and exceptions need Sam's explicit permission.
2. **Set up**, per the plan's "Prerequisites": a branch for the implementation (suggested name `claude/dbsc-implementation`) in this worktree or a new one; `cp -r ../../../web/dist web/dist`; `cd web && npm ci`.
3. **Execute** with `superpowers:subagent-driven-development`, in the execution table's order (1, 2, 4, 3, 5, 7, 6, 8, 9, 10, 11, 12, 13, 14). Commit only at its commit points, after its V-block verification, and run the batch reviews of groups A to D. Update the plan's Status table as tasks land.
4. **Finish**: V12 (the full Go and frontend suites), then up to three codex review rounds of the branch in one new codex session, phrased as a critical correctness review. Then a PR to `dev`, merged, and a report to Sam that lists every Task 14 item recorded as not observed.

## Seams

- **PR #314 landed after the plan.** It shifted the plan's line numbers by a few lines and changed `refreshHandler`, `refreshGrace` (log enrichment with `user_id`), `meHandler`, `changePasswordHandler` and `acceptInvitationHandler` (the `activeAccessToken` helper), and `pendingSessionUser` (which now returns a context). It also added `testutil.CaptureDefaultLog`. The plan's "Code drift" note says how each task handles this. If `dev` moves again before or during execution, compare `internal/api/auth.go`, `auth_mfa.go`, `oauth_*.go`, `middleware_csrf.go`, `internal/store/auth.go` and `internal/store/queries/auth.sql` with what the plan says, before the task that touches them.
- **Migration numbers.** If `dev` gains `000071` or `000072` first, renumber, and change the version boundaries in `TestBrowserSessionsMigrationRoundTrip` to match.
- **The decisions.** If Sam answers differently from the assumed values, change the named constants or branches before the tasks that use them (Tasks 5, 8, 9).

## Operational guardrails from this session

- Never use or change Sam's own Chrome profile (`%LOCALAPPDATA%\Google\Chrome\User Data`) or Claude in Chrome. Use scratch `--user-data-dir` profiles, run Chrome and Edge **headless** (Sam asked for no foreground windows), and delete the profiles afterwards.
- Browser testing method that worked in the prototype:
  - Start the browser with `--remote-debugging-port=<port> --user-data-dir=<scratch> --ignore-certificate-errors-spki-list=<pin>`. Chrome honours the SPKI flag only together with `--user-data-dir`.
  - Open tabs with `PUT http://127.0.0.1:<port>/json/new?<url>`. Only one query parameter survives, because `&` ends the outer query.
  - Record CDP with `cdp-record` (run it with `--help` first).
  - Playwright MCP's `browser_run_code_unsafe` fails with "require is not defined" (papercuts, 2026-12-13).
- Run git commands alone in the Bash tool. Write scripts and file bodies with the Write tool. Run `docker` and `wsl.exe` from the PowerShell tool (global CLAUDE.md).
- Codex reviews use defensive phrasing ("critical correctness review"). A round counts only if codex exits 0 and a `## Findings` block follows the last `tokens used` line. Use at most three rounds, in one codex session, resumed with `codex exec --yolo -m gpt-6.3-astra resume <id> -`. Pass the brief on stdin and run it in the background.
- Pass `--allow-parallel-runners` to `golangci-lint`. Docker is shared with other sessions, so run targeted tests and the full suite only at V12. If the engine answers 500, follow global CLAUDE.md "Docker Engine 500 on Windows".
- PRs into `dev` have no CI; push, open and merge instructed work without asking (Sam's standing preference).

## Deferred, not part of this work

- **SPA recovery after a failed refresh**: `dev/deferred-features.md` §15. It can be picked up any time, independent of DBSC.
- **Prototype leftovers**: `dev/prototypes/dbsc/runs/` holds the prototype's run logs and its certificate key. Git ignores the folder and it is local only. Nothing else depends on it.

## Review of this handoff

- **Round 1, naive fresh agent (2 findings applied):** named the execution order explicitly (the table's order is not numeric); added host paths for the browsers and the CDP recorder.
- **Round 2, recency bias (2 applied):** recorded PR #314's changes to the code the plan touches, found while writing this handoff, in the plan itself; carried forward the SPA follow-up that lived only in the prototype handoff.
- **Round 3, seams (2 applied):** the branch-base conflict between CLAUDE.md and the stale local `dev`; the renumbering rule for migrations.
- **Round 4, operational guardrails (1 applied):** collected the browser-testing method and the codex round rules in one list.
- **Round 5, loss-averse (1 applied):** moved the SPA follow-up into `dev/deferred-features.md` §15 so it survives this handoff.
- **Round 6, executing a plan that passed review without a final re-check (session-specific; the last codex round's fixes were not re-reviewed) (1 applied):** pointed the successor at the plan's "Plan review record" list, so the parts least reviewed get the closest look during the batch reviews.
- **Full pass:** no further material findings.

## Continuation prompt

```
# CVErt Ops: execute the DBSC implementation plan

0. Ground yourself before doing anything else. The state described below was
   observed on 2026-12-14 at 02:36 UTC, except where an entry below says
   otherwise. The world may have moved since; finding that it did is the
   normal case, not an anomaly.

   Answer these before acting on anything below, using whatever commands your
   environment provides. An error or an empty result is information, not a
   malfunction: a missing remote branch usually means it merged and was deleted.
   - Per repository listed: what is checked out, is the working tree clean,
     what is the tip, is the handed-off commit on a remote, do the named
     branches and worktrees still exist?
   - Per PR listed: open, merged, or closed-unmerged; merged as what commit;
     what do its checks say?
   - Per other live thing listed: still as described?

   Two things those answers do NOT settle, both failing toward redoing shipped
   work:
   - A squash or rebase merge rewrites the commit, so the handed-off tip is not
     an ancestor of the target branch even when the work shipped. Absence from
     the target branch is not absence of the work.
   - A PR's state is authoritative only for whether THAT PR merged. Work whose
     commits were cherry-picked, applied by hand, or superseded lands while its
     PR reads closed-unmerged. When PR state and the target branch's contents
     disagree, the contents win: confirm a change is really absent before
     re-creating anything.

   Then reconcile: where this document and live state disagree about anything
   volatile, live state is right and this document is stale. Everything else
   here (decisions, rationale, seams, deferral conditions) still stands. State
   having moved usually means work described as pending has already landed;
   that is not a reason to redo it. If it moved in a way this document does
   not account for (unfamiliar commits, a force-push, someone else's work in
   flight), stop and ask rather than improvising a reconciliation.

   What to check, and what it looked like when observed:
   repo    C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\dpop-dbsc-design-spike-09336b  (clone https://github.com/scarson/CVErt-Ops)  branch claude/dbsc-handoff from origin/dev e09d259a  — carries this handoff; its PR was about to be opened and merged
   branch  dev on origin                        — at e09d259a; contains PR 315 (plan) and PR 312 (prototype results)
   branch  dev local, checked out in C:\Users\Sam\Code\CVErt-Ops  — at 99ea2299, 70 commits behind origin/dev, fast-forwardable
   PR      315 in scarson/CVErt-Ops             — merged as b1f092ab (the plan)
   PR      314 in scarson/CVErt-Ops             — merged as e09d259a (log attributes; changed refresh and /auth/me code, see the plan's "Code drift" note)
   path    migrations/ on origin/dev            — highest 000070
   path    web/dist and web/node_modules in the worktree — both absent
   host    Docker engine                        — answered, server 29.10.1, no containers
   jobs    background jobs, servers, browsers   — none running
   impl    implementation branch for the plan   — none existed yet; no plan task started

1. Read docs/handoffs/2026-12-14-dbsc-implementation-handoff.md (state,
   guardrails, seams), then all of dev/plans/2026-12-13-dbsc-implementation-plan.md.
   Skim dev/plans/2026-12-13-dbsc-prototype-results.md Q2, Q7, Q8 and Q9.
2. In one message, ask Sam: (a) to confirm the plan's "Decisions this plan
   assumes"; (b) whether he fast-forwards local dev in his main checkout or
   allows branching the implementation from origin/dev. Tasks 1, 2, 3, 6, 11
   and 12 do not depend on (a). Nothing starts before (b) is answered, unless
   local dev already contains the plan by then.
3. Set up per the plan's "Prerequisites": implementation branch
   (claude/dbsc-implementation), web/dist copied, npm ci in web/.
4. Execute with superpowers:subagent-driven-development in the execution
   table's order (tasks 1, 2, 4, 3, 5, 7, 6, 8, 9, 10, 11, 12, 13, 14). Commit only at its commit
   points, after the matching V-block, and run the group A to D batch
   reviews. Update the plan's Status table as tasks land.
5. Finish: V12, up to three codex gpt-6.3-astra rounds on the branch (new
   codex session, defensive phrasing), PR to dev and merge, then report to
   Sam with every Task 14 item recorded as not observed.
```
