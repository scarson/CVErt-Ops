# Test-suite audit campaign, 2026-12-14: checkpoint after the audit half

Second checkpoint of the campaign that audits CVErt Ops's default test suites and fixes what it finds. The first checkpoint, `docs/handoffs/2026-12-14-test-suite-audit-campaign-handoff.md`, was written after scoping. This one is written when the baseline, all five inventories and the consolidated findings are on `dev`, every area has its first fix units, and no fix PR has opened yet.

Authoritative files, all under `dev/test-suite-audits/2026-12-14/` on `dev`. This handoff points at them and does not repeat them:

| File | What it is | Read it for |
|---|---|---|
| `CAMPAIGN.md` | The rules every session follows | Section 3 (who owns what, and the files other sessions' work holds), section 5 (the runner and the two Codex slots), section 7 (what a fix PR must prove), section 10 (merge criteria) |
| `DECISIONS.md` | Decision log | The top section: items open for Sam, and decisions made for him overnight |
| `FINDINGS.md` | Ranked findings with unit, owner and state | What is assigned, what is held and why |
| `baseline-timings.md` | The one timed run per package | Every "before" number |
| `inventory-*.md` (18 files) | Per-package evidence and proposed fix units | The detail behind a finding ID |
| `docs/design/test-suite-audit-method.md` (not in the audit directory) | How the campaign was run, what worked, what did not, and the procedure for the next audit | Committed with this handoff. Its section 8, on the fix half, is still to be written |

## Headline state

**Observed at 07:35 UTC on 2026-12-14** (commands: `git status --short`, `git log --oneline -1`, `gh pr list --base dev --state open`, `codex-collab list`, `test-targeted slots`, a listing of the Codex slot directory).

- Orchestrator worktree `C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\beautiful-cannon-c521e3`, branch `claude/beautiful-cannon-c521e3`, tip `23e5558c`, which was `origin/dev` (the merge of PR #342). Uncommitted: the new directory `docs/design/`, one line in `CAMPAIGN.md`, and this file.
- No campaign PR was open. Open PRs to `dev` from other work: #332 and #335 (API contract fixes), #329 (a docs plan), three Dependabot PRs (#321, #322, #323), #108 (old docs).
- Campaign PRs merged so far, all documents: #325, #328, #334, #338, #340, #342 (orchestrator); #327 (Vitest inventory); #330 (alert, notify, worker and small packages); #336 and #337 (`internal/api`); #339 (test infrastructure); #341 (store, merge, feeds).
- Codex turns running: the orchestrator's turn 3 (review of the method document) and the `store-data` session's turn 3. Both Codex slot directories existed.
- Database slots of the runner: one held, one free.
- No plan file of this campaign was on `dev` yet (`ls dev/plans | grep 2026-12-14` showed only two unrelated plans); each session's first plan was in its own worktree, in review.
- Full suite: not run since `36c52358`. The per-package baseline ran every package once at that commit, all passing.

**Second reading, at 07:47 UTC**, just before this file was committed (same commands):

- `origin/dev` was at `17b2543a`, the merge of PR #345.
- Two fix PRs had merged: #343 (two unused Vue components and their 19 tests deleted; Vitest suite 696 to 677) and #345 (three `internal/alert` tests moved from the seeded corpus to targeted CVEs; those tests went from 50.9 s to 1.2 s). From other work, #329 and #332 had merged, and #333 before them.
- Open campaign PRs, neither yet read by the orchestrator: #347 (branch `claude/test-audit-api-u2`, the API session's first unit) and #346 (branch `claude/test-audit-infra-followup`, documents from the infrastructure session).
- The orchestrator's Astra turn 3 had finished; its review is applied to `docs/design/test-suite-audit-method.md`. One Codex turn was running (`cvert-testaudit-alert-notify`). Both slot directories existed; slot 2 was held by the orchestrator on behalf of a toolsmith subagent that was adding an enforced group limit to `codex-collab`.

## What exists now

- **Baseline.** 40 Go packages, one at a time, 965 s, all passing; Vitest 696 tests, 17.95 s. Logs and derived tables are outside the repository in `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\` (`baseline\`, `timing-report\`, `per-package.tsv`, `timings-all.md`).
- **The main result.** One line, `t.Setenv("NVD_API_KEY", ...)` at `internal/testutil/seedcorpus.go:184`, makes all 19 `SeedCorpus` callers and 11 NVD `GoldenPatch` call sites serial. Those 19 tests take 369 s of the 817 s of package elapsed time. The key buys nothing. Removing it is the `infra` session's first PR; a corpus-seeded template database cloned per test is its second.
- **Tools** (toolsmith catalog): `test-targeted` (runner, database slots, case-set comparison), `test-timing-report`, `go-test-inventory`, `codex-collab`.

## Sessions and what each was told to do

Each child works one PR at a time and reports when a PR is ready; the orchestrator merges. Session ids are for `SendMessage`.

| Name, id | Area | Model | Assigned, in order | Held |
|---|---|---|---|---|
| ta-infra `local_cb332fa2-1c1e-440f-a9c1-b9a48c1f8199` | `internal/testutil`, CI, Compose test | Opus 5.5 high | 1. remove the `t.Setenv` and make `TestSeedCorpus` strict. 2. corpus template `NewCorpusDB`. 3. close the `*sql.DB` handles in `NewTestDB`; its own container tests; store-level helpers on `TestDB`; `MockOIDC` options. 4. one CI workflow PR. Also up to six measurement runs of the database lifecycle | the shared SMTP sink (it is to say whether it would build it) |
| ta-alert-notify `local_78c31985-b5b9-4f74-a647-4b736d5911a2` | alert, notify, worker, small packages | Opus 5.5 high | 1. four targeted replacements of `SeedCorpus` in unheld files. 2. `automemlimit` import to a Linux-only file. 3. worker, check and small-package units. 4. `internal/secure` log capture. 5. DSL tables | candidate-cap field, evaluator test seeding, all `internal/notify` units: wait for the fan-out-per-event work |
| ta-api `local_10c0e9e4-0883-4331-ab68-faae67129d4b` | `internal/api` | Opus 5.5 high | 1. `TestSmokeHealthz` on `NewTestDB`, feeds tests. 2. pilot of caller, builder and request helpers on `orgs_test.go`, with timing after each of two commits. 3. middleware hygiene. 4. smoke assertions. 5. the three lockout tests on the real store | corpus tests (helper), SMTP sink users (helper), the other conversion units (pilot numbers, held files) |
| ta-store-data `local_e5a74ceb-412a-47b6-9aed-234d8463f4b0` | store, migrations, merge, ingest, feeds | Opus 5.5 high | 1. tests a broken implementation passes, the two tenant-isolation ones first. 2. feed tests without real rate-limit waits, with a unit test pinning each production limiter. 3. ingest and merge clean-up. 4. discarded setup errors. 5. nine direct store tests. 6. generic feed assertions | corpus readers and shared builders (helpers), long-pole fixtures (helper and held file) |
| ta-web `local_bbf054f2-a5a7-4e13-a4c4-ebbc9cc72e9d` | Vitest | Sonnet 5.5 high (Sam confirmed) | 0. delete two unused components with their specs. 1. node environment for seven specs, measure `reka-ui` pre-bundling. 2. helpers, hygiene, 18 strengthened assertions. 3. two route-parameter specs. Then the dialog defect under TDD | nothing |

Collaborator sessions (`codex-collab`, `gpt-6.3-astra`, high): `cvert-testaudit-orch` and `cvert-testaudit-<area>`.

## In flight

- **A toolsmith subagent** is adding a group limit to `codex-collab` (a configured name prefix and a maximum number of concurrent turns, enforced by the command that launches a turn). When it reports: run the `group set` command it gives for the prefix `cvert-testaudit-` with a maximum of 2, remove the `mkdir` reservation rule from `CAMPAIGN.md` section 5, delete the orchestrator's slot directory `codex-slots/slot-2`, and tell all five children in one step.
- **PRs #347 and #346** are open and unread. Read each diff and its evidence against `CAMPAIGN.md` section 10 before merging.
- **The first PR the campaign most needs** is ta-infra's `t.Setenv` removal; it was not open at 07:47 UTC.

## What happens when the `t.Setenv` removal merges

This is the one cross-area step in the queue, and the orchestrator owns it.

1. Check the PR against `CAMPAIGN.md` section 10 and the evidence asked for in the assignment: `TestMaterialHash_GoldenCorpusMatchesPins` passes, the parallel-caller test fails with the `t.Setenv` restored, the strict `TestSeedCorpus` fails with a feed dropped.
2. Merge. Then run `internal/testutil` and `internal/merge` once on `dev`, one at a time, through the runner with `--whole-package`, after announcing the run to the sessions listed under "Other sessions".
3. Tell ta-alert-notify, ta-api and ta-store-data that `SeedCorpus` and NVD `GoldenPatch` callers may now call `t.Parallel`. Each makes that a small PR of its own for its unheld files, with before-and-after timing of exactly the changed tests. `internal/merge`'s pipeline tests keep direct seeding and become parallel; `internal/store`'s three readers and `internal/alert`'s four corpus tests move to `NewCorpusDB` when it exists.

## Deferred, with what unblocks each

| Item | Waits for | Where to look |
|---|---|---|
| Candidate-cap field in `internal/alert` (approved by Sam on Astra's agreement; Astra's conditions are acceptance criteria) | The fan-out-per-event work merging to `dev`. Its session, "Make orphan recovery track fan-out per event" (`local_9579e8bd-3b3b-4ac5-ab41-a7d50abebb86`), was asked for one line when its PR merges; its branch was `claude/alert-fanout-on-event` with no PR at 06:50 UTC | `DECISIONS.md`, "Production changes: Astra's answer and what was decided"; `CAMPAIGN.md` section 3 |
| All `internal/notify` units; evaluator test seeding and parallelism in `internal/alert`; one corpus replacement in `watchlist_cve_test.go` | The same merge | `FINDINGS.md` section 6 |
| `internal/api` units on files in PRs #332 and #335, and on the files a later "contract follow-ups" PR will take | Each of those PRs merging. Their session, "CVErt Ops agent accessibility assessment" (`local_a769a24b-bc8d-49a5-9c25-8160f7ff927d`), sends one line per merge. #331 and #333 had merged by 07:35 UTC | `CAMPAIGN.md` section 3 |
| Units that adopt a new `internal/testutil` helper (corpus template, store-level builders, SMTP sink, `MockOIDC` options, test transports, golden fixture servers) | The helper's PR on `origin/dev` | `FINDINGS.md` section 5; `inventory-internal-testutil.md` section 7 |
| The remaining `internal/api` conversion units | The pilot's before-and-after numbers on `orgs_test.go` | `inventory-internal-api.md` section 8 |

## Open for Sam (nothing waits on these)

All are at the top of `DECISIONS.md`: how the cap of eight agents counts a session that is only waiting on its Codex turn (the orchestrator and Astra disagree; two Codex turns at once is in force); `testutil.SeedTestCVE` against the rule that forbids raw-SQL CVE rows; three `epss` tests that always skip; five store methods with no production caller; a logger on `worker.Pool`.

## Other sessions on the host

| Session | Id | Agreement |
|---|---|---|
| laserfiche "Integration test coverage audit across .NET and Go MCP" | `local_a9fe1f54-2ddb-4f38-9782-566c34d74631` | Announce full or timing-sensitive runs; no Docker restart without notice. It does not use Docker |
| laserfiche "Unit test suite audit and fixes" | `local_26750a3c-1c4f-45d0-9021-3538daa4647e` | Same |
| "Define and enforce org suspension" | `local_8ebba107-944d-4e12-920a-8206da546f6b` | Same; parent of the fan-out session |
| "Make orphan recovery track fan-out per event" | `local_9579e8bd-3b3b-4ac5-ab41-a7d50abebb86` | Its file list is in `CAMPAIGN.md` section 3; one line when its PR merges |
| "CVErt Ops agent accessibility assessment" | `local_a769a24b-bc8d-49a5-9c25-8160f7ff927d` | Its PRs go first on shared files; it sends file lists and one line per merge; it runs named tests only |

Owed to all of them: one line before each per-wave package run on `dev` and before the final full-suite run, and one line after.

## Guardrails learned this session

- A message to a session that is in the middle of a turn is queued and starts a new turn when that turn ends. Several queued messages are processed one after another. Make each message self-contained and say which earlier one it replaces.
- A rule change goes into `CAMPAIGN.md` and to all five children in the same step.
- Two Codex turns at once, reserved with `mkdir` on `C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/codex-slots/slot-1` or `slot-2`, released with `rm -r` when the turn's `STATUS:` line arrives. The orchestrator's own turns count.
- Take every time written into a document from `date -u`.
- Each commit needs its `dev/implementation-log/` entry. Commit the campaign's documents at milestones, not at every decision.
- Never open or push a `dev` to `main` PR. Never run the `keptingest` tests. Never change a golden fixture.
- A child's "ready" report is not proof. Read the PR's diff and its evidence before merging.

## Priority queue

1. Put the `codex-collab` group limit into use when the toolsmith reports (see "In flight").
2. Review and merge fix PRs as they are reported ready: #347 and #346 are waiting; ta-infra's `t.Setenv` removal matters most.
3. Run the step "What happens when the `t.Setenv` removal merges".
4. Relay merges from the two outside sessions to the children whose held units they release.
5. After each wave of merges: the affected packages once on `dev`, one at a time, through the runner; record before and after in `baseline-timings.md` or a new `wave-N-timings.md`; update `FINDINGS.md` states.
6. Complete section 8 of `docs/design/test-suite-audit-method.md` when the fix half ends.
7. At the end: `go test ./... -p 2` once on `dev`, recorded; a final handoff.

## Review of this handoff

Six passes were made before it was finalised: a reader with no context (added the table of authoritative files and what each is read for); recency bias (added the early agreements with the laserfiche sessions and the Sonnet confirmation, which predate the compaction of the orchestrator's context); seams (added the step that follows the `t.Setenv` merge, because it crosses three areas and belongs to no child); guardrails (moved the Codex slot rule and the queued-message behaviour here from the session); loss of context (checked that every decision made since the first checkpoint is in `DECISIONS.md`; the per-child assignment orders exist only in messages, so the session table above records them); and, specific to this session, **work held by other sessions** (every held unit names the session and the event that releases it). The last full pass changed nothing.

## Continuation prompt

```
# CVErt-Ops test-suite audit: orchestrate the fix half

0. Ground yourself before doing anything else. The state described below was
   observed at 07:47 UTC on 2026-12-14, except where an entry says otherwise.
   The world may have moved since; finding that it did is the normal case, not
   an anomaly.

   Answer these before acting on anything below, using whatever commands your
   environment provides. An error or an empty result is information, not a
   malfunction: a missing remote branch usually means it merged and was deleted.
   - For the repository: what is checked out, is the working tree clean, what
     is the tip, is it on origin/dev, do the named worktrees still exist?
   - For each PR and for "campaign PRs open": open, merged or closed-unmerged;
     merged as what commit?
   - For each session and Codex turn listed: still as described?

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
   repo     C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\beautiful-cannon-c521e3
            (github.com/scarson/CVErt-Ops) branch claude/beautiful-cannon-c521e3,
            origin/dev at 17b2543a (merge of PR #345); the branch held the
            commit that adds this handoff and docs/design/test-suite-audit-method.md,
            about to be opened as a PR to dev and merged
   PRs      campaign PRs open: #347 (API session, first unit) and #346
            (infrastructure session, documents), both unread. Merged: twelve
            document PRs (#325 #327 #328 #330 #334 #336 #337 #338 #339 #340
            #341 #342) and two fix PRs (#343, #345). Other open PRs to dev:
            #335 (API contract fix, holds internal/api and internal/store test
            files), #344, #321, #322, #323, #108
   sessions five children, each with fix units assigned and a first plan in
            review: ta-infra local_cb332fa2-1c1e-440f-a9c1-b9a48c1f8199,
            ta-alert-notify local_78c31985-b5b9-4f74-a647-4b736d5911a2,
            ta-api local_10c0e9e4-0883-4331-ab68-faae67129d4b,
            ta-store-data local_e5a74ceb-412a-47b6-9aed-234d8463f4b0,
            ta-web local_bbf054f2-a5a7-4e13-a4c4-ebbc9cc72e9d
   codex    one campaign turn running (cvert-testaudit-alert-notify); slot
            directories slot-1 and slot-2 both present under
            C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/codex-slots,
            slot-2 held by the orchestrator for a toolsmith subagent that was
            adding an enforced group limit to codex-collab (see "In flight")
   tests    full suite not run since 36c52358; per-package baseline at that
            commit, all passing, logs in
            C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\baseline

You are the orchestrator of a test-suite audit of CVErt Ops (Go 1.27,
PostgreSQL 18, Vue 3). The audit half is done. Your job now is the fix half:
review and merge the child sessions' fix PRs to dev, sequence the units that
depend on each other, and measure. Sam is the user; address him as Sam. He is
offline and has told you to decide with your collaborators and record every
decision for his later review.

Read first, in this order:
1. docs/handoffs/2026-12-14-test-suite-audit-campaign-handoff-2.md (this
   checkpoint: sessions, assignments, what is held and what releases it, the
   step that follows the t.Setenv removal, guardrails, the priority queue).
2. dev/test-suite-audits/2026-12-14/CAMPAIGN.md (the rules; sections 3, 5, 7
   and 10 are the ones you apply to every PR).
3. dev/test-suite-audits/2026-12-14/DECISIONS.md, the top section.
4. dev/test-suite-audits/2026-12-14/FINDINGS.md.

Hard rules:
- You do not write fixes. Child sessions do, one PR at a time each; you merge
  a PR as soon as it meets every criterion in CAMPAIGN.md section 10, after
  reading its diff and its evidence yourself.
- Only ta-infra changes internal/testutil. No session changes a file that
  CAMPAIGN.md section 3 lists as held by other work until that work has merged.
- Every test run goes through
  /c/Users/Sam/.local/share/toolsmith/tools/bin/test-targeted, named tests
  only; --whole-package is for your per-wave checks on dev, one package at a
  time, announced first to the sessions in the handoff's "Other sessions" table.
- At most two Codex turns at once, yours included, reserved with mkdir on the
  slot directories and released when the turn ends.
- A fix must not weaken the suite: case set before and after by name and
  status, a break test for every new helper and every strengthened test,
  before-and-after timing for a performance fix.
- Never open or push a dev-to-main PR. Never run the keptingest tests. Never
  delete a test or change a golden fixture; a proposed deletion goes to
  DECISIONS.md for Sam.
- Each commit gets an entry in dev/implementation-log/. End every report with
  "Full suite: passed at <sha>" or "Full suite: not run since <sha>".

Then work the priority queue in the handoff from the top. When the campaign
ends, complete section 8 of docs/design/test-suite-audit-method.md, run
go test ./... -p 2 once on dev, record it, and write a final handoff.
```
