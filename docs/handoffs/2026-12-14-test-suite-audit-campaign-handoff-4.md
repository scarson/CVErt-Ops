# Test-suite audit campaign, 2026-12-14: fourth checkpoint, twelve fix PRs merged

Fourth checkpoint of the campaign that audits CVErt Ops's default test suites and fixes what it finds. Written at 08:35 UTC because the orchestrator's context was about to be compacted again and Sam was compacting the child sessions. It records what changed since the third checkpoint, `docs/handoffs/2026-12-14-test-suite-audit-campaign-handoff-3.md` (07:55 UTC), and replaces that file's "In flight", "Sessions", "Deferred", "Small things not yet done" and "Priority queue". The table of other sessions on the host and the guardrails in the second checkpoint (`-handoff-2.md`) still hold, with the additions below.

Where to look, all on `dev`:

| File | Read it for |
|---|---|
| `dev/test-suite-audits/2026-12-14/CAMPAIGN.md` | The rules: section 3 (owners, and files other work holds), 5 (runner; the Codex limit, now applied by the tool), 7 (what a fix PR proves), 10 (merge criteria, now including green CI) |
| `dev/test-suite-audits/2026-12-14/DECISIONS.md` | Top section: what is open for Sam, what was decided for him overnight. Decisions D8 (order of the `internal/testutil` work) and D9 (CI gate) |
| `dev/test-suite-audits/2026-12-14/FINDINGS.md` | Every finding with its unit, owner and state |
| `dev/test-suite-audits/2026-12-14/wave-1-timings.md` | The first per-wave check on `dev` (all eight packages pass) and why package times on this host are not a before-and-after measurement |
| `docs/design/test-suite-audit-method.md` | How the campaign is run. Section 8 holds notes collected during the fix half; they are turned into the section's text at the end |

## Headline state

**Observed at 08:30 to 08:34 UTC on 2026-12-14** (`date -u`, `git fetch`, `git status -sb`, `git rev-parse`, `gh pr list --base dev --state open`, `gh pr checks` on the campaign PRs, `codex-collab group list`, `test-targeted slots`, and the app's note of linked sessions). The PR list and the runner slots were read at 08:30; the CI states, the Codex group and the tip of `origin/dev` again at 08:33:48.

- Orchestrator worktree `C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\beautiful-cannon-c521e3`, branch `claude/beautiful-cannon-c521e3`, tip `24cec726`, pushed. `origin/dev` was at `64bf2bc1`, the merge of #367. Uncommitted: edits to `CAMPAIGN.md`, `DECISIONS.md` and `FINDINGS.md` (the CI gate, D9, PR #369's file list, #367's result) and this file; they are committed together right after this reading.
- Open PRs to `dev`:
  - campaign: #366 (API helper pilot), #363 (dialog fix). #367 was merged at 08:33:27 UTC as `64bf2bc1`;
  - other work: #369 (agent-access "contract follow-ups"; holds test files, see `CAMPAIGN.md` section 3), #365 (documents), #108 (old).
- CI: all eleven jobs had passed on #363 and on #366 at 08:33:48. Which commit of each PR those runs were on was not checked. #367's run was green on all eleven jobs before its merge; that run is the first Linux `-race` run covering the campaign's merges up to #362.
- Codex: the group `cvert-testaudit-` had a limit of 2 and no turn running at 08:33:48. The orchestrator's turn 4 (review of #367) had ended with status OK, no findings, verdict approve.
- Runner at 08:30: database slot 1 free; slot 2 held by the API session (`api-u4a-review-fix`).
- Linked sessions as the app reported them at about 08:29 UTC: ta-store-data and ta-alert-notify working; ta-api, ta-infra and ta-web between turns with background work pending. Sam was having each child write a handoff and compact. Sam changed ta-web's model to Opus 5.5 at medium effort (it had been on Sonnet at his earlier instruction).
- Full suite: not run since `36c52358`. Eight packages ran once each on `dev` between 08:15 and 08:26 UTC, all passing (`wave-1-timings.md`). The Vitest suite ran in full on PR heads: 679 cases at `cdce51f9` (#361), 694 on #363's head `eb4c0ddf` as its session reported.

## What merged since the third checkpoint

Fix PRs, each merged after the orchestrator read the diff and checked the evidence:

| PR | What | Measured |
|---|---|---|
| #350 | `automemlimit` imported on Linux only | the `ERROR failed to set GOMEMLIMIT` line gone from a targeted run's log |
| #353 | `SeedCorpus` and NVD `GoldenPatch` without `t.Setenv`; fixture clients send only to their own server and drop `apiKey` and `Authorization`; strict `TestSeedCorpus` | no time yet: callers must call `t.Parallel` |
| #354 | six Vitest specs under node; `reka-ui` pre-bundled | six specs 2.97 s to 0.48 s; suite 21.9 s and 25.7 s without pre-bundling, 17.3 s and 20.2 s with |
| #356 | two tenant-isolation store tests able to fail; direct tests for nine store methods | 14 break tests; listed for Sam in `DECISIONS.md` |
| #358 | Vitest shared helpers and typed fixtures in 39 specs; 18 tests strengthened | 19 failures in the assertion break run; no spec lost an `expect(` |
| #359 | `internal/worker` pool tests on a virtual clock | seven tests 10.08 s to 0.39 s; the package's time did not change (container start) |
| #361 | route-parameter specs for two views (Sam's ruling) | both fail with the watches disabled; Vitest 679 |
| #362 | two `internal/check` property tests as parallel subtests | 6.63 s to 4.28 s; under `-race` 83.4 s to 37.7 s |

| #367 | six corpus tests and one NVD golden test in `internal/alert` made parallel | seven tests 90.08 s to 24.73 s of package time |

Twelve fix PRs are on `dev` in all: #343, #345, #347 and the nine above. Document PRs since the third checkpoint: #357, #360, #368 (orchestrator), #364 (ta-web's handoff).

Also on `dev` from other sessions: #335, #344, #352 (agent-access) and **#355, which makes CI run for pull requests to `dev`**.

## What changed in the rules

1. **Green CI is now a merge criterion for code PRs** (D9; `CAMPAIGN.md` section 10). All five children were told at about 08:30 UTC; four of the five messages were queued, not yet read. PRs #361, #362 and #364 merged before CI covered them; the first green run on any later PR covers them, because CI runs on the merge with `dev`. The run on #355 itself (green at 08:20 UTC) covered every campaign merge up to #353 and #359.
2. **The Codex limit is applied by `codex-collab`** (`group set --prefix cvert-testaudit- --max-turns 2`), from 08:02 UTC. No session reserves a slot by hand. `codex-collab group list` shows holders and waiters. To change the limit, only the orchestrator runs `group set`. If Sam approves four turns: `--max-turns 4`.
3. **The candidate-cap change waits for the fan-out PR.** The fan-out session's third task started at about 08:16 UTC, before the change was begun. No code was written. See "Deferred".

## In flight, with what to do when each returns

1. **PR #367, corpus tests in `internal/alert` made parallel** (ta-alert-notify): **merged at 08:33 UTC** as `64bf2bc1`, while this file was being written. Six false "Not parallel" comments replaced by `t.Parallel()`, one more test and its four subtests made parallel; seven tests 90.08 s to 24.73 s; case set the same; `--race --count 3` passes. The PR had no Astra review, so the orchestrator's own Astra session reviewed the diff (turn 4, brief `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\codex\orch-turn-004.md`, reply `C:\Users\Sam\.local\state\codex-collab\cvert-testaudit-orch\turn-004.reply.md`): no findings, approve. CI was green on all eleven jobs. `FINDINGS.md` rank 1 and ta-alert-notify were updated. Nothing is left to do for it. `internal/alert/watchlist_cve_test.go` also seeds the corpus and stays serial; the fan-out work holds that file.
2. **PR #366, the API helper pilot** (ta-api: test-server, request and caller helpers, piloted on the org tests). The orchestrator had not read it. Its own Astra round (turn 7) was running and a review fix was being tested. When its "ready" line arrives with CI green: read the diff and the three timings (base, after each of its two commits), check the case set and the helper break tests, merge. Then decide the remaining conversion units on the pilot's numbers: assign them only if the pilot shows a saving in lines or time that justifies touching about 1,200 tests, and record the decision in `DECISIONS.md`.
3. **PR #363, the watchlist dialog fix** (ta-web; a product change under TDD). Its session reported three Astra rounds done, head `eb4c0ddf`, web suite 694 of 694, and that it can merge once CI passes. The orchestrator had not read the diff. When CI is green on the head: read the diff (the helper `problemMessage` in `web/src/lib/api/problems.ts`, its spec, the two dialogs and their specs), check that each new spec was shown failing first, merge, and add a line to `DECISIONS.md` under "Product defect: two dialogs show 'validation failed' without the field message" with the list of other places that show only `detail` (the PR body should carry it). After that the web audit is finished; its follow-ups are in `docs/handoffs/2026-12-14-test-audit-web-handoff.md`.
4. **The corpus template `NewCorpusDB`** (ta-infra). Plan `dev/plans/2026-12-14-corpus-template-plan.md` on branch `claude/test-audit-corpus-template`; Astra's first plan round gave 11 findings, all applied; later rounds were running. Its session's handoff is `docs/handoffs/2026-12-14-test-audit-infra-handoff.md` on that branch. When its PR is ready with CI green (`internal/testutil` runs in the job `Test: Other`): check it against Astra's design constraints (a second `sync.Once` with a cached error, no `t.Fatal` inside the `Once`, a template the cluster owns, connections closed before the template is published, the seed checked against the pinned counts, no rate-limiter change, a clone-privacy proof with a third clone), merge, then tell the alert, API and store sessions that corpus tests may use it.
5. **Parallel corpus tests in `internal/api`, `internal/store` and `internal/merge`** (ta-api and ta-store-data). Both were told at 08:14 UTC; the API session had a plan drafted. Small PRs: `t.Parallel` on `SeedCorpus` and NVD `GoldenPatch` callers in files no other work holds.

## Sessions: what each is doing and what comes next

Session ids are for `SendMessage`. Each works one PR at a time. A message to a session in the middle of a turn waits until that turn ends. Sam was compacting them, so each may have lost recent instructions: when a session next reports, check its stated next unit against this table and correct it in one message.

| Name, id | Doing at 08:31 UTC | Then, in order |
|---|---|---|
| ta-alert-notify `local_78c31985-b5b9-4f74-a647-4b736d5911a2` | #367 open; next the SMTP dial timeout (three tests in `internal/notify/worker_test.go` and `resolution_test.go`; the fan-out session agreed it lands now, and gets one line when it merges) | the rest of the small-packages unit (branch `claude/test-audit-small`, half done, not run); `internal/secure` log capture without a production change; DSL tables; the candidate-cap plan and its Astra review, no code. Its handoff: `docs/handoffs/2026-12-14-test-audit-alert-notify-fix-units-handoff.md` on `claude/test-audit-small` |
| ta-infra `local_cb332fa2-1c1e-440f-a9c1-b9a48c1f8199` | corpus template (item 4) | shared SMTP sink per test binary; `NewTestDB` closes its `*sql.DB` handles; the rest of D8's order; the CI unit last, re-scoped against the merged workflow |
| ta-api `local_10c0e9e4-0883-4331-ab68-faae67129d4b` | #366 (item 2) | parallel corpus tests; the three `TestDBLockout_*` tests on the real store; the middleware-hygiene and smoke-assertion units; further conversion units only if decided after the pilot |
| ta-store-data `local_e5a74ceb-412a-47b6-9aed-234d8463f4b0` | told to do the parallel corpus tests in `internal/store` and `internal/merge` first | feed tests without real rate-limit waits, with a unit test pinning each production limiter (this unit also owns the `t.Setenv` in `internal/feed/nvd/golden_test.go` and `internal/feed/epss/golden_test.go`); ingest and merge clean-up; discarded setup errors; generic feed assertions |
| ta-web `local_bbf054f2-a5a7-4e13-a4c4-ebbc9cc72e9d` | #363 waiting for CI (item 3) | nothing further; the web audit ends with #363 |

## Deferred, and what releases each

- **The candidate-cap change** (four tests, 114 s). Waits for the fan-out session's PR ("PR 3" in its messages; session `local_1ee2e349-af30-435c-8fc3-dfe39f9f2856`, branch `claude/alert-fanout-impl-7f13e9`), which Sam decides when to merge. That session sends a line when it merges. Then ta-alert-notify builds the change on top of it with every acceptance criterion in `DECISIONS.md` ("Production changes: Astra's answer and what was decided") unchanged. Until then: plan and plan review only.
- **Everything else held by the fan-out work** is unchanged from the third checkpoint: the evaluator test seeding, `t.Parallel` in the held `internal/alert` files, `watchlist_cve_test.go`, the `internal/notify` client, receiver and log-capture units, the held `internal/store` tests and the activation long-pole fixture.
- **Tests in files PR #369 holds** (list in `CAMPAIGN.md` section 3). Released when #369 merges; the agent-access session (`local_a769a24b-bc8d-49a5-9c25-8160f7ff927d`) sends a line. Then tell ta-api and ta-store-data. #369 adds a query-string middleware in `internal/api/server.go`, so the API session merges `dev` before its next targeted run.

## Seams

- **The fan-out session and new store tests.** `TestAdminListDeliveries` (new file `internal/store/admin_list_test.go`, PR #356) calls `mustUpsertDelivery`, defined in a file the fan-out work holds, and expects one delivery row per rule and channel, which that work changes. The fan-out session was told at 08:07 UTC. If its PR breaks that test, the fix belongs on its branch.
- **The fan-out session's whole-package runs.** Its third task runs `internal/store`, `internal/alert`, `internal/api` and `migrations` as whole packages. It held them until the orchestrator's "done" line (sent 08:26 UTC). Before the orchestrator's next whole-package runs, send it a line first, as before.
- **CI and merges that preceded it.** #358, #361 and #362 merged before CI ran for `dev`. #367's run, green on all eleven jobs, ran on a merge with `dev` that contained them, so they have now passed on Linux (the date assertions with `TZ` set in the test, the route specs, the parallel check subtests). If a later run fails on a test that an earlier campaign PR changed, treat it as a campaign regression and fix it on its own small PR; it is not the fault of the PR whose run shows it.
- **The API session and #335.** `CreateWatchlistItem` and `DeleteWatchlistItem` changed (row lock; `(nil, nil)` when the watchlist is not live; `DeleteWatchlistItem` returns the row). Sessions with branches cut before 08:02 UTC merge `dev` first.
- **ta-web's model.** Sam moved it from Sonnet to Opus 5.5 at medium effort. Its remaining work is only #363.

## Small things not yet done

- Wave 2 measurement, as `wave-1-timings.md` says: after the parallel-corpus PRs merge, run `internal/alert`, `internal/api`, `internal/store` and `internal/merge` on `dev` twice in a row each, announced first, and write `wave-2-timings.md`.
- When #363 merges: the `DECISIONS.md` line described in item 3.
- The orchestrator's Astra turn 4 was a read-only review told not to run tests, and it has ended; its log (`C:\Users\Sam\.local\state\codex-collab\cvert-testaudit-orch\turn-004.log`) has not been checked for temporary directories under `%TEMP%`. Check it and remove any that are its own.
- Local branches `pr-353`, `pr-358`, `pr-361` in the orchestrator's worktree were fetched for review and can be deleted.
- The toolsmith's test fixtures for the Codex group limit are in `C:\Users\Sam\AppData\Local\Temp\claude\s\163574925928\scratchpad\cc-slots` and can be deleted.
- A whole-package run of `cmd/cvert-ops` or `internal/worker` starts a Postgres container that most of its tests do not need; for `internal/worker` that start is the package's whole time. Not in `FINDINGS.md` yet as its own row; add it as an `infra` candidate.
- For the final method document: consider committing example briefs (a child's brief, an Astra review brief) under `docs/design/`, with names and paths made generic.
- Still open for Sam and waiting on nothing: how his cap of eight counts a session that only waits on its own Codex turn; `SeedTestCVE` against the raw-SQL rule; three always-skipping `epss` tests; five store methods with no production caller; a logger on `worker.Pool`. All in the top section of `DECISIONS.md`.

## Guardrails added since the third checkpoint

- A message to a working session is not read until its turn ends. Do not rely on a message to change what a session is doing now. Stopping a session's turn while it runs break tests can leave a mutated production file in its worktree; it was not done.
- A code PR merges only on green CI plus every local criterion. Read `gh pr checks <n>` yourself; a session's statement that CI passed is not proof.
- A PR may be merged on its body and the orchestrator's own checks before the session's "ready" line, but only when the body carries all the evidence, an Astra review is recorded in it, and CI is green.
- One whole-package run on this host is not a timing measurement (a factor of two either way was seen with no code change). Report package times as indicative; the evidence for a saving is a pair of runs taken minutes apart.
- When a PR adds tests in new files, ask which helpers and which behaviour they depend on, and whether other work in flight changes them.
- Do not put `cd` in front of a command in a Bash call that should leave the shell in the worktree root; a later call then runs in the wrong directory.
- `test-targeted cases ... | grep -P` fails in Git Bash; write the listing to a file and search that.

## Priority queue

1. #363: its session said it is ready once CI passes, and CI had passed at 08:33 UTC. Confirm the green run is on the PR's current head, read the diff, merge (in flight, item 3). If it is already merged when this is read, check that the `DECISIONS.md` line exists.
2. #366 when its "ready" line arrives with green CI on its final commit (item 2).
3. The parallel-corpus PRs from ta-api and ta-store-data; then wave 2 (pairs of runs) and `wave-2-timings.md`.
4. The corpus template from ta-infra (item 4), then its announcement to the three sessions.
5. The SMTP dial-timeout PR; one line to the fan-out session when it merges.
6. Relay merges from the agent-access session (#369) and the fan-out session (its PR) to the children they release; record each in `CAMPAIGN.md` section 3.
7. After each wave of merges: the affected packages once on `dev`, one at a time, announced first.
8. End of campaign: `go test ./... -p 2` once on `dev`, announced first and recorded; section 8 of `docs/design/test-suite-audit-method.md` written from its notes; a final handoff.

## Review of this handoff

Six passes were made over the text; findings were applied in place.

- **Naive reader (2 findings applied):** "PR 3" is the fan-out session's own name for its pull request and is now explained where it first appears; the count of fix PRs was checked against the list (twelve after #367).
- **Recency (2 applied):** the 08:07 UTC notice to the fan-out session about `TestAdminListDeliveries` and the announced order for the infra session (D8) were added; both predate the last half hour.
- **Seams (2 applied):** the fan-out session's whole-package runs and the PRs merged before CI covered them.
- **Guardrails (1 applied):** "a session's statement that CI passed is not proof" was added to the merge guardrail.
- **Loss (2 applied):** the cleanup items (local review branches, toolsmith fixtures, Codex scratch) and the container-start observation for `internal/worker`.
- **Rule-change propagation, chosen for this session** because two rules changed in the last hour (the CI gate and the Codex limit) and a rule that changed in one document but not in the others misleads the next reader (2 applied): `FINDINGS.md`'s statement that CI changes cannot be verified on `dev` was corrected, and `inventory-ci.md`'s unit description, which still says CI runs only for `main`, is named in the infra session's re-scoping instead of being edited, because that file belongs to the infra session.

While the file was being written, #367's review and CI finished and it was merged. The headline state, item 1, the merged table, the priority queue and the continuation prompt were changed to match, and the naive-reader, seam and rule-change passes were repeated over the changed parts: one finding, that the CI readings on #363 and #366 do not say which commit they ran on, which is now stated where the reader acts on it. A last pass over all six found nothing further.

## Continuation prompt

```
# CVErt-Ops test-suite audit: fix half, merge queue with CI gate

0. Ground yourself before doing anything else. The state described below was
   observed at 08:30 to 08:34 UTC on 2026-12-14, except where an entry says
   otherwise. The world may have moved since; finding that it did is the
   normal case, not an anomaly.

   Answer these before acting on anything below, using whatever commands your
   environment provides. An error or an empty result is information, not a
   malfunction: a missing remote branch usually means it merged and was deleted.
   - For the repository: what is checked out, is the working tree clean, what
     is the tip, where is origin/dev, do the named worktrees still exist?
   - For each PR named: open, merged or closed-unmerged; merged as what
     commit; what do its checks say?
   - For each session, Codex turn, slot and background job listed: still as
     described?

   Two things those answers do NOT settle, both failing toward redoing shipped
   work:
   - A squash or rebase merge rewrites the commit, so a handed-off tip is not
     an ancestor of the target branch even when the work shipped. Absence from
     the target branch is not absence of the work.
   - A PR's state is authoritative only for whether THAT PR merged. Work whose
     commits were cherry-picked, applied by hand or superseded lands while its
     PR reads closed-unmerged. When PR state and the target branch's contents
     disagree, the contents win: confirm a change is really absent before
     re-creating anything.

   Then reconcile: where this prompt and live state disagree about anything
   volatile, live state is right and this prompt is stale. Decisions,
   rationale, deferral conditions and guardrails still stand. State having
   moved usually means work described as pending has already landed; that is
   not a reason to redo it. If it moved in a way this prompt does not account
   for (unfamiliar commits, a force-push, someone else's work in flight), stop
   and ask rather than improvising a reconciliation.

   What to check, and what it looked like when observed:
   repo      C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\beautiful-cannon-c521e3
             (github.com/scarson/CVErt-Ops) branch claude/beautiful-cannon-c521e3,
             tip 24cec726, pushed; origin/dev at 64bf2bc1; uncommitted edits to
             CAMPAIGN.md, DECISIONS.md and FINDINGS.md under
             dev/test-suite-audits/2026-12-14/ and the new file
             docs/handoffs/2026-12-14-test-suite-audit-campaign-handoff-4.md,
             committed and merged to dev right after the reading
   PR 367    alert corpus tests in parallel: merged at 08:33:27 UTC as
             64bf2bc1, after an Astra review with no findings and a CI run
             green on all eleven jobs
   PR 366    API helper pilot: open; all eleven CI jobs passed at 08:33:48,
             commit of that run not checked; its own Astra round and a review
             fix were in progress; not yet read by the orchestrator
   PR 363    watchlist dialog fix: open, head eb4c0ddf as its session
             reported; all eleven CI jobs passed at 08:33:48, commit of that
             run not checked; not yet read by the orchestrator
   PR 369    agent-access contract follow-ups (other work): open at 08:30;
             holds the test files listed in CAMPAIGN.md section 3
   PRs 365, 108   other work, documents: open at 08:30
   merged    fix PRs 343 345 347 350 353 354 356 358 359 361 362 367; each
             confirmed when merged, not re-queried afterwards
   sessions  ta-alert-notify local_78c31985-b5b9-4f74-a647-4b736d5911a2 and
             ta-store-data local_e5a74ceb-412a-47b6-9aed-234d8463f4b0 working;
             ta-infra local_cb332fa2-1c1e-440f-a9c1-b9a48c1f8199, ta-api
             local_10c0e9e4-0883-4331-ab68-faae67129d4b and ta-web
             local_bbf054f2-a5a7-4e13-a4c4-ebbc9cc72e9d between turns; Sam was
             compacting each of them
   codex     group cvert-testaudit- limit 2, no turn running at 08:33:48; the
             orchestrator's own session cvert-testaudit-orch had done 4 turns
   runner    at 08:30: database slot 1 free, slot 2 held by the API session
   jobs      no background command of the orchestrator was running
   other     the fan-out session local_1ee2e349-af30-435c-8fc3-dfe39f9f2856
             had started its third task at about 08:16 UTC; its PR was not
             open
   tests     full suite not run since 36c52358; eight packages ran once each
             on dev between 08:15 and 08:26 UTC, all passing
             (dev/test-suite-audits/2026-12-14/wave-1-timings.md)

You are the orchestrator of a test-suite audit of CVErt Ops (Go 1.27,
PostgreSQL 18, Vue 3). The audit is done and the fix half is under way: five
child sessions write fixes for one area each, and you review and merge their
PRs to dev, sequence the units that depend on each other or on other sessions'
work, and measure. Sam is the user; address him as Sam. His standing
instruction for the night: "do not block on asking me things - collaborate
with your collaborators and make sensible decisions and record them for later
review."

Read first, in this order:
1. docs/handoffs/2026-12-14-test-suite-audit-campaign-handoff-4.md (this
   checkpoint: what is in flight and what to do when each item returns, each
   session's order of work, what is deferred and on whom, seams, small things
   not yet done, the priority queue).
2. docs/handoffs/2026-12-14-test-suite-audit-campaign-handoff-2.md, only for
   its table of other sessions on the host and its guardrails.
3. dev/test-suite-audits/2026-12-14/CAMPAIGN.md, sections 3, 5, 7 and 10.
4. dev/test-suite-audits/2026-12-14/DECISIONS.md, the top section and D8, D9.
5. dev/test-suite-audits/2026-12-14/FINDINGS.md and wave-1-timings.md.

Hard rules:
- You do not write fixes. Child sessions do, one PR at a time each. You merge
  a PR that changes code only when every criterion in CAMPAIGN.md section 10
  is met, an Astra review is recorded, its CI run is finished and green (read
  `gh pr checks` yourself), and you have read its diff and its evidence
  yourself. A child's "ready" is not proof. A documents-only PR does not wait
  for CI.
- The candidate-cap change in internal/alert waits for the fan-out session's
  PR to merge. Plan and plan review only until then; every acceptance
  criterion in DECISIONS.md stays.
- Only ta-infra changes internal/testutil. No session changes a file that
  CAMPAIGN.md section 3 lists as held by other work.
- Every test run goes through
  /c/Users/Sam/.local/share/toolsmith/tools/bin/test-targeted, named tests
  only. --whole-package is for your checks on dev, one package at a time,
  announced first to the other sessions on the host, with a "done" line after.
- The Codex limit (two campaign turns at once, yours included) is applied by
  codex-collab; only you run `codex-collab group set`.
- A fix must not weaken the suite: case set before and after by name and
  status, a break test for every new helper and every strengthened or
  converted test, before-and-after timing for a performance fix taken as a
  pair minutes apart. One whole-package run on this host is not a timing
  measurement.
- A message to a session in the middle of a turn is read only when the turn
  ends. The children were being compacted: when one reports, check its stated
  next unit against the handoff's table and correct it in one message.
- Never open or push a dev-to-main PR. Never run the keptingest tests. Never
  delete a test or change a golden fixture; a proposed deletion goes to
  DECISIONS.md for Sam.
- Decide open questions with your Astra collaborator (codex-collab session
  cvert-testaudit-orch) and record each in DECISIONS.md as decided by the
  orchestrator for Sam's review. What the brief reserves for Sam stays open.
- Each commit gets an entry in dev/implementation-log/. Take times from
  `date -u`. End every report with "Full suite: passed at <sha>" or
  "Full suite: not run since <sha>".

Then work the priority queue in the fourth handoff from the top. When the
campaign ends, run go test ./... -p 2 once on dev (announced first), record
it, write section 8 of docs/design/test-suite-audit-method.md from its notes,
and write a final handoff.
```
