# Test audit: corpus-seeded API tests in parallel — plan

**Goal:** Take the `internal/api` tests that `SeedCorpus` kept serial out of the serial phase, now that `SeedCorpus` no longer calls `t.Setenv`. Every test keeps its name and its assertions.

**Architecture:** Test-only change in `internal/api/check_integration_test.go` and `internal/api/cves_fix_status_test.go`: three tests call `t.Parallel()`, and the comment sentences that gave the old reason are removed. `cves_test.go`, which holds the largest caller, is held by other work and waits for a later unit.

**Tech Stack:** Go 1.27 `testing`, the campaign runner `test-targeted`.

**Source:** finding API-1 (and API-3 for the `GoldenPatch` callers) in `dev/test-suite-audits/2026-12-14/inventory-internal-api.md`; assigned by the orchestrator on 2026-12-14 after PR #353 merged.

## Living Document Contract

This plan is a living document. Every executing agent MUST update it as
execution progresses, not only at completion.

Where this project has no git repository, every reference below to a SHA,
a branch, or a PR means the nearest durable equivalent the project does
offer (a dated revision, a build identifier, a release tag), and where
none exists the banner states that plainly. An invented SHA is worse than
an absent one: it reads as an anchor and sends the next agent looking for
a commit that never existed.

- **Before any phase claim:** no phase may be claimed while the
  **Plan review** line in Execution Status reads ⬜ NOT RUN. An unreviewed
  plan is not executable. Run the review (`plan-review-cycle`) and let its
  completion flip the line, or — if this plan was legitimately exempted by
  the user — record that at the line as ⏭ SKIPPED with the date, so the
  exemption is visible instead of indistinguishable from an omission. A
  line still reading ⬜ at execution time means the gate was skipped
  silently, which is the one state this record exists to make impossible.
- **On phase claim:** before flipping your own banner, the executor MUST
  check the preceding phase's banner against git reality — a ✅ SHIPPED
  banner's recorded SHA reachable on the default branch, a 🚧 banner live
  per the stale-claim signals below. If a banner does not match reality,
  correct it first. A plan's accuracy is checked by the next agent to
  arrive, not by the one who left it; this is the only read-back the
  contract has. Then flip your own banner to 🚧 IN PROGRESS
  with a claim timestamp (ISO 8601 UTC) and the active branch name. The
  banner MUST NOT include an expected-completion estimate — agents cannot
  reliably estimate their own wall-clock, and a fabricated duration
  becomes a stale anchor that misleads future readers. Followers
  encountering a 🚧 banner determine liveness by observable signals (PR
  existence, recent branch commits), not by arithmetic on expected times.
  See `/writing-plans-enhanced` §Plan construction requirements for the
  stale-claim reclaim protocol.
- **On phase ship:** the executor MUST update that phase's **Execution
  Status** banner with the shipped commit SHA(s) and date. If a PR is
  open, the PR number and URL MUST appear in the Execution Status table.
  Recorded SHAs stay resolvable because this project merges with
  `--merge` and preserves per-commit history; under a squash-merge
  workflow, record the squashed commit that landed on the default branch
  instead, or the banner points at a SHA no reader can find.
  **The banner ships in its own commit, after the work.** A commit
  cannot contain its own hash, so the banner naming a SHA cannot ride
  in the commit that SHA identifies. Commit the work with a pathspec
  that excludes this plan, read the SHA back from git, then commit the
  banner and table update on top. Amending is not a way out — it
  rewrites the SHA you just recorded. Where the phase ships through a
  PR, **On PR merge** below is a second such update for the same
  reason, and lands after the merge.
- **On phase defer:** the executor MUST update the banner with ⏸ status
  AND a prose description of the unblock condition + a link to the
  likely-unblocker artifact (plan page, task, or PR whose own Execution
  Status banner will signal completion). Prose + link is durable across
  paraphrases and scope edits; exact-string coordination between agents
  is not.
- **On PR merge:** the executor MUST record the merge SHA in the banner
  + the Execution Status table.
- **On deviation from the written plan** (scope edits, structural
  refactors, dropped tasks, reordered phases): the executor MUST
  inline-document the deviation in the affected task AND summarize it
  in the Execution Status section's "Deviations" subsection.
  Deviation state MUST NOT live only in PR notes or status reports.
- **On discovery** (pre-existing drift surfaced during execution, new
  bugs found, architectural issues noted): the executor MUST record it
  in the Execution Status section's "Discoveries" subsection with
  pointers to the files/lines affected. Follow-up dispatches read this
  subsection to avoid duplicate discovery work.

**Layout invariant.** Only the two one-line headers — **Plan review** and
**Overall** — sit above the status table; the table follows them directly.
Deviations and Discoveries are subsections
*below* it and MUST NOT be placed above it — the table is what a reader
needs in the first screen, and it stops being that the moment a growing
narrative sits on top of it. Entries in both subsections are a one-line
summary plus a pointer to where the detail lives (the affected task, the
file:line); they are not the place to tell the story.

The plan SHOULD reflect reality at the end of every session that touches
it. Anything worth putting in a status report to the user is worth
putting in the plan.

Rationale: `/writing-plans-enhanced` §Plan construction requirements.
Writing at ship time is
cheap; reconstruction by downstream readers is expensive, compounds
across dispatches, and fails silently when state is split across PR
notes and commit messages.



## Execution Status
<!-- Plan review and Overall are the only lines above the table. New content goes
     in the Deviations / Discoveries subsections below it — never above the table. -->

**Plan review:** ⏭ SKIPPED 2026-12-14 — the orchestrator ruled that this one-statement change needs no separate plan round: Astra reviews this plan with the PR, in one turn with round 3 of the API-U6f/U6b plan
**Overall:** Phase 1 shipped on the branch at `29762bc2`; PR #374 open, Astra review done and its corrections applied; CI pending.

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 1 — Before-run, `t.Parallel`, after-runs, PR | 🚧 Shipped on branch, PR open | `29762bc2` | branch `claude/test-audit-api-corpus-parallel`; PR number in the banner below |

### Deviations
- Phase 1 Step 2: the first comment sentence is at `check_integration_test.go:235-236` and the kept one at `:236-238`, one line earlier than drafted; corrected in the step before execution.
- Plan review: independent cross-model rounds by the session's Astra collaborator, not `plan-review-cycle` (the campaign forbids starting Claude subagents, `CAMPAIGN.md` section 11; the orchestrator assigned review to Astra and allowed this plan to share one review turn with another).

### Discoveries
- _None yet._

## Context the executor needs

- PR #353 (`49caa068` on `dev`) removed the `t.Setenv` from `testutil.SeedCorpus` and `testutil.GoldenPatch(t, "nvd", ...)` (`dev/plans/2026-12-14-seedcorpus-without-setenv.md`). Their callers may now call `t.Parallel`.
- In `internal/api` the callers that only that `t.Setenv` kept serial, and the files that hold them:
  - `check_integration_test.go`: `TestCheckIntegration_GoldenCorpus` (13.75 s in the baseline), `TestCheckIntegration_GoldenCorpusNoCursors` (15.62 s).
  - `cves_fix_status_test.go`: `TestGetCVEFixStatus_SeededCorpus` (15.88 s).
  - `cves_test.go`: `TestCVEs_KEVFieldsOnSeededCorpus` (33.92 s) and the three `TestGetCVE_*` tests that call `GoldenPatch(t, "nvd", ...)`. **Held** by the agent-access session's coming "contract follow-ups" PR (`CAMPAIGN.md` section 3); left out of this unit and named in the PR body.
- Other blockers checked: none of the three tests calls `t.Setenv`, `t.Chdir` or `CaptureDefaultLog`, or writes a package variable or registry (`grep -nE 'Setenv|Chdir|CaptureDefaultLog|RegisterFeed|ResetRegistry|SetDefault' internal/api/check_integration_test.go internal/api/cves_fix_status_test.go` finds only `TestLogUnreadableFixStatusSources`, a different test). `checkCursors` (`check_integration_test.go:32`) is a package map that is only read. Each test has its own database (`newSecurityFixture`, `NewTestDB`). `TestGetCVEFixStatus_SeededCorpus` checks `fixed_at` against a `start` it takes after its own seed, which a parallel run does not change.
- `TestGetCVEFixStatus_SeededCorpus` keeps its current `fixed_at` check. The accepted change to compare with the stored `cve_fix_first_seen` row belongs to the unit that moves it onto a corpus clone (orchestrator, 2026-12-14), not to this one.
- Runner, Codex and PR rules: as in `dev/plans/2026-12-14-test-audit-api-u2-u6f-u6b-plan.md`, "Context the executor needs", except that `codex-collab` now takes Codex slots itself.

## Phase 1 — Before-run, `t.Parallel`, after-runs, PR

**Execution Status:** 🚧 IN PROGRESS — claimed 2026-12-14T08:45Z (branch `claude/test-audit-api-corpus-parallel`, from `origin/dev` `8d0ed8bb`); Steps 1-5 done, change committed at `29762bc2`; PR open, Astra review and CI pending

BEFORE starting work:
1. Invoke /superpowers:test-driven-development
2. Read `dev/testing-pitfalls.md` §1 and §16

Branch `claude/test-audit-api-corpus-parallel`, cut from `origin/dev`. Check `gh pr list --base dev --state open --json number,title,files` for the two files first.

- [x] **Step 1:** Before-run of the three tests (label `api-corpus-before`). Expected PASS; record which of them ran serially (no `pause` event).
- [x] **Step 2:** Add `t.Parallel()` as the first statement of the three tests. Remove only the comment sentences that are now false: "SeedCorpus sets an environment variable, so the test itself cannot run in parallel." (`check_integration_test.go:235-236`), the same in `:486-487`, and "// Not parallel: SeedCorpus sets an environment variable." (`cves_fix_status_test.go:50`). Keep the sentence on the subtests sharing one server (`:236-238`).
- [x] **Step 3:** After-run (label `api-corpus-after`); `diff-cases` against the before-run: SAME. Timing table per test: elapsed, serial or parallel.
- [x] **Step 4:** `--count 3 --race` once on the three tests (label `api-corpus-race3`): PASS; three terminal passes per name in the raw log.
- [ ] **Step 5:** `golangci-lint run --allow-parallel-runners ./internal/api/...`. Commit with a log entry; plan banner commit with its own entry; PR titled `test(api): corpus-seeded tests run in parallel`. No break test (adding `t.Parallel` only). Astra review; report to the orchestrator.

Do NOT: touch `cves_test.go` (held); change any assertion; change `internal/testutil`.

**Results** (logs in `C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/api/`):

| Test | Before s (serial) | After s (parallel) | Race, iteration 1 s | Race, iteration 3 s |
|---|---|---|---|---|
| `TestCheckIntegration_GoldenCorpus` | 20.69 | 25.65 | 33.56 | 20.70 |
| `TestCheckIntegration_GoldenCorpusNoCursors` | 16.22 | 25.50 | 32.86 | 20.31 |
| `TestGetCVEFixStatus_SeededCorpus` | 14.41 | 25.45 | 33.07 | 20.28 |
| Package elapsed | 52.24 | 27.72 | 77.06 (all three iterations) | |

Before (`api-corpus-before`, at `8d0ed8bb`): PASS, 24 cases, no top-level `pause`. After (`api-corpus-after`): PASS, 24 cases, three top-level `pause` events, `diff-cases` SAME. Each test takes longer, likely because the three seeds now run at once on the shared container and CPU (not isolated); the three-test run finished 24.5 s (47 %) sooner. This does not establish the saving for the whole `internal/api` package. Race (`api-corpus-race3`, `--count 3 --race`): PASS, 72 terminal passes (24 × 3), no `DATA RACE`. Lint: 0 issues.

Astra PR review (turn 8, at `2e3efe2e`): the three tests share no fixture data, registry or default logger with other parallel tests (they do update the process-wide Prometheus collectors, which no test reads as absolute values); timing assertions keep their meaning; comment removals correct. Corrections applied to this record and the PR body: the race column held the first iteration's times under a "last" label; the unchanged loop rows and the log directory and runner statuses are added to the PR body (`CAMPAIGN.md` section 10).
