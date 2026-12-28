# Test-suite audit campaign: checkpoint after scoping

Handoff for the orchestrator of the 2026-12-14 audit of the default test run (`go test ./...` and the Vitest suite), its fix plans and its fix PRs to `dev`. Written when the five child sessions had started and the timed baseline was running. A later checkpoint of the same campaign gets its own file (`-handoff-2.md` and so on).

## Where the durable state lives

| Artifact | What it holds |
|---|---|
| `dev/test-suite-audits/2026-12-14/CAMPAIGN.md` | The binding rules for every session: scope, test-run discipline, what a fix PR must show, phases A to D |
| `dev/test-suite-audits/2026-12-14/README.md` | Area table and owners, whole-suite counts with commands, inventory template |
| `dev/test-suite-audits/2026-12-14/DECISIONS.md` | Decisions D1 to D5 and the section of items flagged for Sam |
| `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\` | Outside the repository: `baseline\` (logs), `codex\` (Codex briefs), `runs\<area>\` (children's run logs) |
| `~/.local/state/codex-collab/cvert-testaudit-*` | Codex session state per name; any session can `send` to a session by name |

The task as Sam gave it is long. Its constraints are carried into `CAMPAIGN.md`. Points that are in Sam's instructions and are the orchestrator's own duties, not the children's:

- After each significant milestone (inventory, audit, findings, fix plans, each wave of merged fixes) run the `superpowers-plus:handoff` skill.
- After each wave of merges, run the affected packages once on `dev`, one at a time, before the next wave starts.
- At the end, run the full suite once on `dev` with `-p 2` and record the result.
- Merge each PR as soon as it meets every criterion in `CAMPAIGN.md` section 10. Do not let PRs queue.
- Never open or push to a `dev` to `main` PR.
- Every proposed deletion, and every test that asserts nothing but its own fake, goes in `DECISIONS.md` for Sam.
- At most eight agents at once (Claude sessions plus Codex turns in flight), at most two DB-backed `go test` invocations at once, each `-p 2` or lower.
- Sessions can be started only in a turn that Sam's own message began. All five children were started in the first turn for that reason. Every later phase goes to a child as a message (`SendMessage` with its `local_...` id).

## Headline state (readings, not facts)

Observed 2026-12-14 06:42 UTC, at tip `36c52358` of branch `claude/beautiful-cannon-c521e3` in the worktree `C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\beautiful-cannon-c521e3`:

- The branch equalled `origin/dev` (`36c52358`, merge of PR #324) and had one untracked directory, `dev/test-suite-audits/`. This handoff, that directory and an implementation-log entry were committed right after this reading (`f4b5b24e`) and merged to `dev` as PR #325 at 06:45 UTC (`origin/dev` then `c66ba704`).
- Open PRs to `dev` were #321, #322, #323 (Dependabot) and #108 (an old docs PR). None came from this campaign.
- The orchestrator's desktop session id was `local_90f959ae-a6bb-4054-ad4f-7a34a90d6e52` ("Test suite audit and performance plan").
- The five child sessions were all working on their first turn:

| Name | Session id | Worktree under `.claude\worktrees\` | Model |
|---|---|---|---|
| `ta-api` | `local_10c0e9e4-0883-4331-ab68-faae67129d4b` | `test-audit-api-29b61f` | Opus 5.5 high |
| `ta-store-data` | `local_e5a74ceb-412a-47b6-9aed-234d8463f4b0` | `test-audit-store-data-86fe3f` | Opus 5.5 high |
| `ta-alert-notify` | `local_78c31985-b5b9-4f74-a647-4b736d5911a2` | `test-audit-alert-notify-17051d` | Opus 5.5 high |
| `ta-infra` | `local_cb332fa2-1c1e-440f-a9c1-b9a48c1f8199` | `test-audit-infra-e3d524` | Opus 5.5 high |
| `ta-web` | `local_bbf054f2-a5a7-4e13-a4c4-ebbc9cc72e9d` | `test-audit-web-0b5099` | Sonnet 5.5 high |

- Codex sessions: `cvert-testaudit-orch` (the orchestrator's, one turn, status OK) and `cvert-testaudit-api`, `-store-data`, `-alert-notify`, `-web` each running a first turn. Four turns in flight at once is over the two-turn convention: all four children started within the same minute, before any could see the others in `codex-collab list`. `cvert-testaudit-infra` had not started.
- The timed Go baseline had just started as a background shell task of the orchestrator session: a loop over `baseline\packages-with-tests.txt` (40 packages) running `go test -json -count=1 -timeout=900s <pkg>` one package at a time into `baseline\<package-slug>.jsonl`, appending `package, exit code, start time, wall seconds` to `baseline\wall.tsv`. `wall.tsv` was still empty. The loop prints `BASELINE-DONE` at the end. The shell tool call had a 10-minute timeout parameter, and it was not known whether that limit applies to a background task.
- `baseline\vitest.json` (Vitest JSON report: 50 files, 696 tests, all passed, 17.95 s wall) and `baseline\go-test-list.txt` (output of `go test -list '.*' ./...`: 3,685 tests and 1 fuzz target in 40 packages) existed.
- The toolsmith subagent building the runner `test-targeted` had not delivered: `/c/Users/Sam/.local/share/toolsmith/tools/bin/` held no such file. It had been sent one follow-up (container auto-detection for `NewTestSMTP`, `testcontainers` and `docker compose`).
- Docker: one `postgres:18-alpine` container and one Ryuk reaper belonging to another session were up about a minute before the baseline began.

## What was done in this session

1. Read the earlier test-infrastructure work (a subagent summarized the health review, coverage reports, corpus plan and about 25 implementation-log entries). Its summary is not saved in a file. The parts that shaped decisions are in `DECISIONS.md` D3 to D5 and in the child briefs' "leads".
2. Messaged three other sessions (D1 in `DECISIONS.md`): the two laserfiche-cli-mcp orchestrators and "Define and enforce org suspension" (`local_8ebba107-944d-4e12-920a-8206da546f6b`). The offer: nobody restarts Docker Desktop without messaging the others, and each announces full-suite or timing runs. No replies had arrived at 06:42 UTC. The baseline start was announced to the two laserfiche orchestrators (the message said "about 06:50 UTC"; the real start was about 06:41).
3. Took static counts, the Vitest baseline and the `go test -list` inventory.
4. Opened the Astra session and adopted most of its critique (D2 to D5).
5. Wrote `CAMPAIGN.md`, `README.md`, `DECISIONS.md`.
6. Started the five child sessions on phases A and B (inventory and findings). Each was told to end its turn with a report and an inventory PR to `dev`, and not to start fixes.

## In flight, and what each needs next

- **Baseline loop.** When it prints `BASELINE-DONE`: check `wall.tsv` for a non-zero exit code per package. A package that failed at container setup with a reaper or engine error is an environment failure: rerun that package alone and record the rerun. If the loop was killed part-way, run the remaining packages the same way (the packages already done have a row in `wall.tsv`). Then: tell the two laserfiche orchestrators it ended; message all five children that the logs are complete, with the file naming (`internal-api.jsonl`, `internal-store.jsonl`, `cmd-cvert-ops.jsonl`, ...); write `dev/test-suite-audits/2026-12-14/baseline-timings.md` (per-package wall and elapsed, case counts including subtests, slowest tests, host conditions: another session's Postgres container was up at the start, five child sessions and four Codex turns were starting).
- **Runner tool.** When the toolsmith reports: put the absolute command and a usage summary in `README.md` section "Tools" (children are told to look there), and tell the children. Until then no child runs tests: phase A is static. If the tool never arrives, the fallback is plain `go test -json -run '^(A|B)$' <pkg>` with the orchestrator acting as the lock by granting runs one or two at a time.
- **Children's reports.** Each ends its first turn with an inventory PR and a report. For each: read the inventory file itself (a report is not proof), merge the docs PR if it touches only its own inventory files and an implementation-log entry, and collect findings into `FINDINGS.md`.

## Not yet started

1. `FINDINGS.md`: consolidate all areas, rank by cost, assign PR-sized, file-disjoint fix units. Review the ranking with `cvert-testaudit-orch`.
2. Record for Sam in `DECISIONS.md`: every test that asserts only its own fake, every proposed deletion, every product defect.
3. Wave 1: `ta-infra` lands new or changed helpers in `internal/testutil` (small, additive PRs), and package sessions land fixes that need no new helper. Wave 2: package sessions adopt the helpers, gated on `origin/dev` containing the helper PR.
4. Per PR: check the criteria in `CAMPAIGN.md` section 10 against the PR body and the saved logs, then merge.
5. Per wave: affected packages once on `dev`, one at a time. End: one full `go test ./... -p 2` on `dev`.
6. Handoff after each milestone. Implementation-log entry per commit.

## Leads from the static pass (hypotheses, each to be confirmed by a child's inventory)

- `testutil.SeedCorpus` runs eight feed adapters at their real rate-limit intervals (MSRC one second between detail requests, Red Hat half a second), an estimated 5.5 s per call before merge work, and calls `t.Setenv`, so callers are serial. 20 call sites (alert 9, api 4, store 3, merge 2, testutil 2). Astra favours a second, lazily prepared template database per test binary holding the seeded corpus. `ta-infra` evaluates the design.
- About 644 registration and 568 login call sites in `internal/api` tests go through handlers that run Argon2id.
- `NewTestDB` is called at 1,797 sites; each call clones the template, opens two pgx pools and drops the database.
- `t.Parallel()` is nearly universal, so the saving is in fixed costs, not in parallelisation. The exceptions are `internal/alert`, `internal/ingest`, `internal/notify`, `internal/config`, `cmd/cvert-ops`.
- CI test jobs take 2 to 6 minutes each with `-race`; `Test: Other` is the critical path. `ci.yml` runs only for `main`.
- `go test -list` printed an ERROR line from `automemlimit` ("failed to set GOMEMLIMIT ... cgroups is not supported on this system"). It comes from a test binary that imports the server's `main` package. Test output is meant to be pristine: `ta-alert-notify` owns `cmd/cvert-ops` and has not been told about this line.

## Operational guardrails learned so far

- A new worktree needs `web/dist` copied from the main checkout before any Go build of `internal/api`, `cmd/cvert-ops` or `web`, and needs `npm ci` in `web/` before Vitest.
- `tee` to a file in a directory that does not exist fails without stopping the pipeline. Create the directory first.
- The self-reported model line of a Codex reply is not reliable ("GPT-6 (Codex), effort unspecified"). `codex-collab status --name <name>` shows the model and effort the session was started with.
- Children starting together cannot honour a "check `codex-collab list` first" convention. Stagger Codex use in later phases by naming, in each phase message, when a child should take its review turn.

## Review of this handoff

Six perspectives were applied in one pass and a second full pass found nothing further.

- Naive fresh agent: added the session-id table, the file-naming of baseline logs and the orchestrator's own duties from Sam's instructions.
- Recency bias: added the early coordination messages and the unanswered questions to the org-suspension session.
- Seams: the runner tool not delivered while children are told to use it; the baseline loop possibly killed by the tool timeout; the four concurrent Codex turns.
- Guardrails: listed above; the campaign rules are in `CAMPAIGN.md`.
- Loss-averse: the subagent's summary of earlier work exists only in the session transcript; the leads section carries what was used.
- Session-specific, shared-host load: the campaign's own agents are the largest new load on the host tonight. Recorded what was running at the baseline start so its timings are read with that in mind.

## Continuation prompt

````
# CVErt-Ops test-suite audit campaign: orchestrator

0. Ground yourself before doing anything else. The state described below was
   observed at 2026-12-14 06:42 UTC. The world may have moved since. Finding
   that it did is the normal case, not an anomaly.

   Answer these before acting, with whatever commands your environment gives
   you. An error or an empty result is information, not a malfunction: a
   missing remote branch usually means it merged and was deleted.
   - Repository: what is checked out, is the tree clean, what is the tip, is it
     on the remote?
   - Per PR to dev from this campaign: open, merged or closed unmerged?
   - Per child session and Codex session listed: still there, working or idle?
   - The baseline loop and the runner tool: finished, delivered?

   Two things those answers do not settle, both failing toward redoing shipped
   work:
   - A squash or rebase merge rewrites the commit, so a handed-off tip is not
     an ancestor of the target branch even when the work shipped. Absence from
     the target branch is not absence of the work.
   - A PR's state settles only whether that PR merged. When PR state and the
     contents of dev disagree, the contents win: confirm a change is really
     absent before re-creating anything.

   Then reconcile: where this document and live state disagree about anything
   volatile, live state is right. Decisions, rationale, seams and guardrails
   still stand. State having moved usually means pending work has landed; that
   is not a reason to redo it. If it moved in a way this document does not
   account for (unfamiliar commits, a force-push, another session's work in
   the same files), stop and ask Sam.

   What to check, and what it looked like when observed:
   repo    C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\beautiful-cannon-c521e3
           (github.com/scarson/CVErt-Ops) branch claude/beautiful-cannon-c521e3.
           At 06:46 UTC its tip was c66ba704 = origin/dev (the merge of PR
           #325), with this file edited and not yet committed
   PRs     to dev from this campaign: #325 (audit scaffolding and this
           handoff) was merged at 06:45 UTC. Other open PRs to dev: #321,
           #322, #323 (Dependabot), #108 (old docs)
   session ta-api local_10c0e9e4-0883-4331-ab68-faae67129d4b: working, turn 1
   session ta-store-data local_e5a74ceb-412a-47b6-9aed-234d8463f4b0: working, turn 1
   session ta-alert-notify local_78c31985-b5b9-4f74-a647-4b736d5911a2: working, turn 1
   session ta-infra local_cb332fa2-1c1e-440f-a9c1-b9a48c1f8199: working, turn 1
   session ta-web local_bbf054f2-a5a7-4e13-a4c4-ebbc9cc72e9d: working, turn 1
   codex   cvert-testaudit-orch: 1 turn, OK. cvert-testaudit-api, -store-data,
           -alert-notify, -web: first turn running. -infra: not started
           (check: /c/Users/Sam/.local/share/toolsmith/tools/bin/codex-collab list)
   job     baseline loop, a background shell task of the orchestrator session
           that wrote this: at 06:45 UTC four of 40 packages were done, all
           exit 0 (the wall-seconds column of wall.tsv is empty because bc is
           not installed; take wall time from the start-time column or from
           the Time fields in each log). A new session cannot
           see that task; judge it by the files in
           C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\baseline\
           (one .jsonl per package, wall.tsv with one row per finished package,
           40 packages in packages-with-tests.txt)
   tool    test-targeted in /c/Users/Sam/.local/share/toolsmith/tools/bin/:
           not delivered
   docker  one postgres:18-alpine container of another session was up

1. You are the orchestrator of an audit of CVErt-Ops's default test run, then
   fix plans, then fix PRs to dev. Read, in this order:
   docs/handoffs/2026-12-14-test-suite-audit-campaign-handoff.md (this
   checkpoint, including the orchestrator's own duties from Sam's
   instructions), then dev/test-suite-audits/2026-12-14/CAMPAIGN.md, README.md
   and DECISIONS.md, then the project CLAUDE.md.

2. Finish the baseline. If wall.tsv has fewer than 40 rows and no go test is
   running, run the missing packages one at a time the same way
   (go test -json -count=1 -timeout=900s <pkg> into baseline\<slug>.jsonl, one
   row appended to wall.tsv). If a package failed at container setup with a
   reaper or Docker engine error, rerun it alone and record the rerun. Never
   restart Docker Desktop without first messaging the other orchestrators
   (DECISIONS.md D1). Then write
   dev/test-suite-audits/2026-12-14/baseline-timings.md and message the five
   children that the logs are complete.

3. If the runner tool exists, put its command and usage in README.md section
   "Tools" and tell the children. If it does not, ask the toolsmith again
   (brief: named-test runner over go test -json and Vitest with a host-wide
   two-slot lock for container-backed runs, plus cases, diff-cases and timings
   subcommands over saved logs).

4. As each child ends its first turn with an inventory PR: read the inventory
   file, merge the PR if it holds only that area's inventory files and an
   implementation-log entry, and collect its findings. If a child's PR is
   already merged, its findings still need consolidating unless FINDINGS.md
   already has them.

5. Write dev/test-suite-audits/2026-12-14/FINDINGS.md: all areas, ranked by
   cost, with PR-sized, file-disjoint fix units. Review the ranking with the
   Codex session cvert-testaudit-orch (codex-collab send). Record in
   DECISIONS.md, under "Flagged for Sam", every test that asserts only its own
   fake, every proposed deletion and every product defect.

6. Send each child its fix units by SendMessage to its local_... id. Wave 1:
   ta-infra's internal/testutil helpers and package-local fixes that need no
   new helper. Wave 2: adoption of those helpers, gated on origin/dev
   containing the helper PR. New sessions cannot be started except in a turn
   Sam's own message began, so all work goes to the five existing children.

7. Merge each fix PR as soon as it meets CAMPAIGN.md section 10. After each
   wave run the affected packages once on dev, one at a time. At the end run
   go test ./... -p 2 once on dev and record it. Run the superpowers-plus
   handoff skill after each milestone.
````
