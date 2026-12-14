# Test-suite audit campaign, 2026-12-14: checkpoint with the fix half under way

Third checkpoint of the campaign that audits CVErt Ops's default test suites and fixes what it finds. Written at 07:55 UTC because Sam was going offline for the night and the orchestrator's context was about to be compacted. It records what changed since the second checkpoint, `docs/handoffs/2026-12-14-test-suite-audit-campaign-handoff-2.md` (state after the audit half, 07:47 UTC), and replaces that file's "In flight", "Sessions" order and "Priority queue". The second checkpoint's lists of authoritative files, other sessions on the host and guardrails still hold and are not repeated.

Where to look, all on `dev`:

| File | Read it for |
|---|---|
| `dev/test-suite-audits/2026-12-14/CAMPAIGN.md` | The rules: section 3 (owners, and files other work holds), 5 (runner, Codex limit), 7 (what a fix PR proves), 10 (merge criteria) |
| `dev/test-suite-audits/2026-12-14/DECISIONS.md` | Top section: what is open for Sam, what was decided for him overnight, the acceptance criteria of the candidate-cap change |
| `dev/test-suite-audits/2026-12-14/FINDINGS.md` | Every finding with its unit, owner and state |
| `docs/design/test-suite-audit-method.md` | How the campaign is run; its section 8 (the fix half) is still to be written |

## Headline state

**Observed at 07:52 UTC on 2026-12-14** (`git fetch`, `git status --short`, `git log --oneline -1`, `gh pr list --base dev --state open`, `codex-collab list`, listings of the Codex slot directory and of `test-targeted slots`, and the app's list of linked sessions).

- Orchestrator worktree `C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\beautiful-cannon-c521e3`, branch `claude/beautiful-cannon-c521e3`, tip `16ae5fcd`. `origin/dev` was at `79215625` (the merge of the Dependabot PR #323). Uncommitted: edits to `CAMPAIGN.md`, `DECISIONS.md` and `FINDINGS.md`, and this file; they are committed together right after this reading.
- No campaign PR was open. Open PRs to `dev` from other work: #335 (API contract fix; holds test files, see `CAMPAIGN.md` section 3), #344 (a design document), #108 (old).
- Merged campaign PRs: fourteen of documents (#325, #327, #328, #330, #334, #336, #337, #338, #339, #340, #341, #342, #346, #349) and three fixes (#343, #345, #347). Each merge was confirmed when it was made; the list was not re-queried at 07:52.
- All five child sessions were working. One campaign Codex turn was running (`cvert-testaudit-api`). Both Codex slot directories existed: `slot-1` held by `cvert-testaudit-api`, `slot-2` held by the orchestrator on behalf of the toolsmith subagent (see "In flight").
- Both database slots of the runner were free.
- The three Dependabot PRs open at the start of the campaign (#321 `doyensec/safeurl`, #322 oxlint, #323 `golang-jwt/jwt`) were no longer open; #323 was the tip of `origin/dev`. Not checked: whether #321 and #322 merged or closed.
- Full suite: not run since `36c52358`. The per-package baseline ran every package once at that commit, all passing. The Vitest suite ran in full on the head of PR #343: 677 of 677.

## What merged since the second checkpoint

| PR | What | Measured |
|---|---|---|
| #343 | Two Vue components that nothing imported, with their specs, deleted (Sam's ruling) | Vitest 696 to 677, exactly the 19 named tests |
| #345 | Three `internal/alert` tests moved from the seeded corpus to targeted CVEs through `merge.Ingest`; rows of two KEV tests made subtests | those three tests 50.9 s to 1.2 s; six-test run 80.1 s to 42.8 s |
| #347 | `TestSmokeHealthz` on the shared test database; eight feeds tests parallel | eleven-test run 15.4 s to 9.0 s; one Postgres container fewer |
| #346 | Database-lifecycle measurements and the infrastructure owner's verdict on each requested helper (documents) | container start 4 to 9 s per test binary; a corpus clone costs about 0.02 s more than an empty one |
| #349 | `docs/design/test-suite-audit-method.md` and the second checkpoint | |

## In flight, with what to do when each returns

1. **The candidate-cap change in `internal/alert`, against a deadline.** Owner: ta-alert-notify. Sam approved it on Astra's agreement; Astra's conditions are its acceptance criteria (`DECISIONS.md`, "Production changes: Astra's answer and what was decided"). The fan-out-per-event implementation holds `internal/alert/evaluator.go`; its session ("Implement alert fan-out recorded on the event", `local_1ee2e349-af30-435c-8fc3-dfe39f9f2856`) agreed at about 07:55 UTC that the cap change may land **only if it is on `dev` before that work's third task starts**, which it expected one to two hours later. It will send a line when that task is about to start.
   - When ta-alert-notify reports the PR ready: read the diff and every criterion's evidence. Then ask the fan-out session whether its third task has started.
   - If it answers "not started": merge, and send it one line that the change is on `dev`.
   - If it has started, or does not answer: do not merge. Tell ta-alert-notify the PR waits for the fan-out PR to merge; it stays open or is closed with its branch kept, and is rebased then.
   - If the PR is not ready by the time the fan-out session says its third task is starting: the same. The deadline relaxes no criterion.
2. **The SMTP dial-timeout change** (three tests in `internal/notify/worker_test.go` and `resolution_test.go`). Owner: ta-alert-notify, after the cap change. The fan-out session agreed it may land now; its own task near those tests is its eighth. When it merges, send the fan-out session one line.
3. **The corpus helper's `t.Setenv` removal.** Owner: ta-infra. Not open at 07:52 UTC. It is the PR the campaign most needs; what follows its merge is in "The cross-area step" below.
4. **A toolsmith subagent** is adding a group limit to `codex-collab` (a name prefix with a maximum number of concurrent turns, enforced by the command that launches a turn). The orchestrator holds Codex slot 2 for it, so that the campaign stays at eight agents. When it reports: read its reply; run the `group set` command it gives, for prefix `cvert-testaudit-` and a maximum of 2; replace the `mkdir` reservation rule in `CAMPAIGN.md` section 5 with one sentence saying the tool enforces the limit; remove the directory `C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/codex-slots/slot-2`; tell all five children in one step that reservations are no longer made by hand. If the subagent's result was lost with the orchestrator's context, check `codex-collab group list`: if the subcommand exists, the tool was delivered; if not, remove the orchestrator's slot directory and keep the `mkdir` rule.
5. **Four whole-suite Vitest runs** by ta-web for its runtime PR (interleaved before and after). If the difference is inside the spread, the node-environment change still goes in on the six-file measurement, and the `reka-ui` pre-bundling is dropped.

## Sessions: what each is doing and what comes next

Session ids are for `SendMessage`. Each works one PR at a time and reports when it is ready.

| Name, id | Doing now | Then, in order |
|---|---|---|
| ta-alert-notify `local_78c31985-b5b9-4f74-a647-4b736d5911a2` | candidate-cap change (item 1 above) | SMTP dial timeout; `automemlimit` import to a Linux-only file (before-log saved); worker, check and small-package units under one plan (run the changed `internal/check` tests once with `--race` before and after); `internal/secure` log capture without a production change; DSL tables. A small PR making its remaining corpus tests parallel goes ahead of whatever it is on once the `t.Setenv` removal is on `dev` |
| ta-infra `local_cb332fa2-1c1e-440f-a9c1-b9a48c1f8199` | should be on the `t.Setenv` removal with the strict `TestSeedCorpus`; it had several messages queued | corpus template `NewCorpusDB`; `NewTestDB` closes its `*sql.DB` handles; its own container tests; store-level helpers on `TestDB`; `MockOIDC` options; one CI workflow PR, which nothing on `dev` can verify |
| ta-api `local_10c0e9e4-0883-4331-ab68-faae67129d4b` | plan review for the middleware-hygiene and smoke-assertion units | pilot of the caller, server-builder and request helpers on `orgs_test.go` in two commits with timing at base and after each; the three `TestDBLockout_*` tests on the real store; then, when the helpers exist, its corpus tests |
| ta-store-data `local_e5a74ceb-412a-47b6-9aed-234d8463f4b0` | its first unit: store tests a broken implementation passes, the two tenant-isolation tests first | feed tests without real rate-limit waits, with a unit test pinning each production limiter; ingest and merge clean-up; discarded setup errors; nine direct store tests; generic feed assertions |
| ta-web `local_bbf054f2-a5a7-4e13-a4c4-ebbc9cc72e9d` | runtime PR (node environment for seven specs, measure pre-bundling) and the branch for helpers, hygiene and 18 strengthened assertions | two route-parameter specs; the dialog defect under TDD |

## The cross-area step after the `t.Setenv` removal merges

Unchanged from the second checkpoint, restated because it belongs to no child:

1. Check ta-infra's PR against `CAMPAIGN.md` section 10 and the evidence asked for: `TestMaterialHash_GoldenCorpusMatchesPins` passes; the parallel-caller test fails with the `t.Setenv` restored; the strict `TestSeedCorpus` fails with a feed dropped; a statement of where a developer's real `NVD_API_KEY` can be sent.
2. Merge. Announce, then run `internal/testutil` and `internal/merge` once on `dev`, one at a time, with `test-targeted go --whole-package`.
3. Tell ta-alert-notify, ta-api and ta-store-data that `SeedCorpus` and NVD `GoldenPatch` callers may call `t.Parallel`. Each makes a small PR for its unheld files with before-and-after timing of the changed tests. `internal/merge`'s pipeline tests keep direct seeding.
4. After those merge, run `internal/alert`, `internal/api`, `internal/store` and `internal/merge` once each on `dev`, one at a time, and record the figures beside the baseline (a new file `wave-1-timings.md` in the audit directory).

## Deferred, with what unblocks each

| Item | Waits for |
|---|---|
| In `internal/alert`: evaluator test seeding through the merge pipeline, `t.Parallel` on the needlessly serial tests, the `createTestOrg` clean-up, one corpus replacement in `watchlist_cve_test.go`. In `internal/notify`: the client, receiver and log-capture units and the 501-row seed loop. In `internal/store`: tests in held files and the long-pole activation fixture | The fan-out-per-event PR merging to `dev`. Its session said the PR is many hours away and that Sam decides when it merges; it sends one line when it does. Likely after this campaign's night. The units are listed in `FINDINGS.md` section 6 |
| `internal/api` and `internal/store` units on the files of PR #335 and of a later "contract follow-ups" PR (watchlist tests, `cves_test.go`, `ingest_test.go`) | Each of those PRs merging; their session ("CVErt Ops agent accessibility assessment", `local_a769a24b-bc8d-49a5-9c25-8160f7ff927d`) sends one line per merge |
| Units that adopt a new `internal/testutil` helper | The helper's PR on `origin/dev` |
| The remaining `internal/api` conversion units | The pilot's before-and-after numbers; the orchestrator decides on them |
| Whether ta-infra builds a shared SMTP sink | Its verdict is in `inventory-internal-testutil.md` section 7 (merged in PR #346), which the orchestrator has not yet read. Read it and decide, weighing the three slow Inbucket tests and the 14 password-reset tests that send to the host's port 1025 |

## Small things not yet done

- Add a pointer from `baseline-timings.md` to the database-lifecycle measurements in `inventory-db-lifecycle.md`.
- Pass to ta-api a lead from the store inventory: seven `TestRoleRecompute_*` tests in `internal/api/scim_roles_test.go` call store methods without HTTP and could move to `internal/store`.
- Tell ta-web, from the collaborator's review of the method document: when a Vitest run selects several titles, compare the cases that ran against an explicit expected list, because one misspelt title can go unnoticed when another matches.
- A parked idea from ta-alert-notify: a `testutil` helper that returns all golden patches of one feed would give `TestProductMatch_SeededCorpus` an exact, cheaper fixture. The corpus template makes it unnecessary; raise it only if the template slips.
- When ta-store-data's first PR merges, list the two strengthened tenant-isolation tests in `DECISIONS.md` for Sam. When the dialog defect fix merges, list it there too. When the CI workflow PR is opened, flag in `DECISIONS.md` that it cannot be verified on `dev`.
- For the final version of the method document: the collaborator asked for sanitised example briefs to be committed under `docs/design/`, because the originals are outside the repository.

## Open for Sam (nothing waits on these)

At the top of `DECISIONS.md`: how the cap of eight agents counts a session that only waits on its Codex turn; `testutil.SeedTestCVE` against the rule that forbids raw-SQL CVE rows; three `epss` tests that always skip; five store methods with no production caller; a logger on `worker.Pool`; and, for information, that part of the campaign cannot finish until the fan-out change merges.

## Guardrails added since the second checkpoint

- A message to a busy session can arrive after an earlier, now superseded one. When the order of a session's work changes, say "this replaces the order in my last message" and restate the whole order.
- Before merging anything that touches a file another session holds by agreement, ask that session at merge time; an agreement made an hour earlier is a reading, not a fact.
- The fan-out session and the agent-access session announce their package runs; announce yours to both before a whole-package check, as well as to the sessions in the second checkpoint's table.
- Do not edit `PLAN.md`, `CLAUDE.md`, `AGENTS.md` or the two pitfalls documents beyond the lines that name the thing a campaign PR changes; other work holds them.

## Priority queue

1. The candidate-cap PR when it is reported ready (item 1 of "In flight"); it has a deadline.
2. Any other fix PR reported ready: read the diff and the evidence, merge. ta-infra's `t.Setenv` removal first if several wait.
3. The toolsmith's delivery (item 4 of "In flight").
4. "The cross-area step" when its trigger merges.
5. Relay merges from the two outside sessions to the children they release; record released files in `CAMPAIGN.md` section 3.
6. "Small things not yet done".
7. Commit the campaign's documents at milestones, each commit with its `dev/implementation-log/` entry; update the states in `FINDINGS.md` as PRs merge.
8. At the end: `go test ./... -p 2` once on `dev`, announced first, recorded; section 8 of the method document; a final handoff.

## Review of this handoff

Six passes. A reader with no context: added the table of files and what each is read for, and spelled out both branches of the candidate-cap merge. Recency: added the overnight decisions that predate the last hour (golden feed tests, lockout tests, nine store tests) by pointing at `DECISIONS.md`, and the four Vitest timing runs. Seams: the candidate-cap change against the fan-out work's third task, the SMTP change against its eighth, the `t.Setenv` removal against three areas, the `codex-collab` change against turns launched by the old version. Guardrails: four added above. Loss of context: the "Small things not yet done" list holds what existed only in the conversation. **Specific to this session, work that depends on another session's timing**: every such item names the session, the event, who sends the line, and what to do on each outcome, including no answer. The last full pass changed one thing: the count of merged document PRs in the headline, with a note that the list was not re-queried.

## Continuation prompt

```
# CVErt-Ops test-suite audit: fix half, overnight orchestration

0. Ground yourself before doing anything else. The state described below was
   observed at 07:52 UTC on 2026-12-14, except where an entry says otherwise.
   The world may have moved since; finding that it did is the normal case, not
   an anomaly.

   Answer these before acting on anything below, using whatever commands your
   environment provides. An error or an empty result is information, not a
   malfunction: a missing remote branch usually means it merged and was deleted.
   - For the repository: what is checked out, is the working tree clean, what
     is the tip, where is origin/dev, do the named worktrees still exist?
   - For "campaign PRs open" and each PR named: open, merged or
     closed-unmerged; merged as what commit?
   - For each session, Codex turn, slot and subagent listed: still as described?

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
             tip 16ae5fcd; origin/dev at 79215625; uncommitted edits to
             CAMPAIGN.md, DECISIONS.md and FINDINGS.md under
             dev/test-suite-audits/2026-12-14/ and the new file
             docs/handoffs/2026-12-14-test-suite-audit-campaign-handoff-3.md,
             committed and merged to dev right after the reading
   PRs       campaign PRs open: none. Fix PRs merged: #343, #345, #347.
             Other open PRs to dev: #335 (API contract fix, holds test files),
             #344, #108
   sessions  five children, all working: ta-infra
             local_cb332fa2-1c1e-440f-a9c1-b9a48c1f8199, ta-alert-notify
             local_78c31985-b5b9-4f74-a647-4b736d5911a2, ta-api
             local_10c0e9e4-0883-4331-ab68-faae67129d4b, ta-store-data
             local_e5a74ceb-412a-47b6-9aed-234d8463f4b0, ta-web
             local_bbf054f2-a5a7-4e13-a4c4-ebbc9cc72e9d
   codex     one campaign turn running (cvert-testaudit-api); slot directories
             slot-1 (holder cvert-testaudit-api) and slot-2 (holder: the
             orchestrator, for a toolsmith subagent) under
             C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/codex-slots
   subagent  a toolsmith subagent of the orchestrator was adding a group
             limit to codex-collab; not yet reported. Re-check with
             `codex-collab group list` (the subcommand exists only if it
             was delivered)
   deadline  the fan-out session local_1ee2e349-af30-435c-8fc3-dfe39f9f2856
             expected its third task to start one to two hours after 07:55
             UTC; the candidate-cap change may merge only before that
   tests     full suite not run since 36c52358; per-package baseline at that
             commit, all passing, logs in
             C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\baseline;
             both database slots of the runner free

You are the orchestrator of a test-suite audit of CVErt Ops (Go 1.27,
PostgreSQL 18, Vue 3). The audit is done and the fix half is under way: five
child sessions write fixes for one area each, and you review and merge their
PRs to dev, sequence the units that depend on each other or on other sessions'
work, and measure. Sam is the user; address him as Sam. He is offline for the
night and has told you: "do not block on asking me things - collaborate with
your collaborators and make sensible decisions and record them for later
review."

Read first, in this order:
1. docs/handoffs/2026-12-14-test-suite-audit-campaign-handoff-3.md (this
   checkpoint: what is in flight and what to do when each item returns, each
   session's order of work, what is deferred and on whom, the priority queue).
2. docs/handoffs/2026-12-14-test-suite-audit-campaign-handoff-2.md, for the
   table of other sessions on the host and the guardrails; its "In flight" and
   "Priority queue" are superseded.
3. dev/test-suite-audits/2026-12-14/CAMPAIGN.md, sections 3, 5, 7 and 10.
4. dev/test-suite-audits/2026-12-14/DECISIONS.md, the top section.
5. dev/test-suite-audits/2026-12-14/FINDINGS.md.

Hard rules:
- You do not write fixes. Child sessions do, one PR at a time each. You merge
  a PR as soon as it meets every criterion in CAMPAIGN.md section 10, after
  reading its diff and its evidence yourself. A child's "ready" is not proof.
- The candidate-cap PR from ta-alert-notify merges only if the fan-out session
  (local_1ee2e349-af30-435c-8fc3-dfe39f9f2856) confirms, when you ask at merge
  time, that its third task has not started. Otherwise it waits for that
  work's PR. The deadline relaxes none of the acceptance criteria in
  DECISIONS.md.
- Only ta-infra changes internal/testutil. No session changes a file that
  CAMPAIGN.md section 3 lists as held by other work, except where that work's
  session has agreed and CAMPAIGN.md or the handoff says so.
- Every test run goes through
  /c/Users/Sam/.local/share/toolsmith/tools/bin/test-targeted, named tests
  only. --whole-package is for your checks on dev, one package at a time,
  announced first to the other sessions on the host.
- At most two campaign Codex turns at once, yours included.
- A fix must not weaken the suite: case set before and after by name and
  status, a break test for every new helper and every strengthened or
  converted test, before-and-after timing for a performance fix.
- Never open or push a dev-to-main PR. Never run the keptingest tests. Never
  delete a test or change a golden fixture; a proposed deletion goes to
  DECISIONS.md for Sam.
- Decide open questions with your Astra collaborator (codex-collab session
  cvert-testaudit-orch) and record each in DECISIONS.md as decided by the
  orchestrator for Sam's review. What the brief reserves for Sam stays open.
- Each commit gets an entry in dev/implementation-log/. End every report with
  "Full suite: passed at <sha>" or "Full suite: not run since <sha>".

Then work the priority queue in the third handoff from the top. When the
campaign ends, run go test ./... -p 2 once on dev, record it, write section 8
of docs/design/test-suite-audit-method.md, and write a final handoff.
```
