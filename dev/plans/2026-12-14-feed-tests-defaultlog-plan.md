# Feed tests replace the default logger through testutil/defaultlog: implementation plan

> **For Claude:** executed in the session that wrote it (the `store-data` session of the 2026-12-14 test-suite audit). One PR to `dev`, a unit the orchestrator assigned at 15:31 UTC after the api session found the defect (PR #455) and the infra session added the fix (PR #457, `internal/testutil/defaultlog`).

**Goal:** The 11 tests in `internal/feed/{epss,generic,ghsa,kev,nvd}/adapter_test.go` that swap the default logger by hand use `defaultlog.Replace(t, handler)` with the same handler and options. No production code changes.

**Architecture:** A hand-made swap (`slog.SetDefault(slog.New(capture))`, restored with `slog.SetDefault(previous)` or `slog.SetDefault(slog.New(origHandler))`) leaves the standard `log` package writing to the capture's handler: `slog.SetDefault` with a handler other than slog's own default redirects the `log` package, restoring slog does not undo it, and slog's default handler writes through the `log` package, so every later default-logger line in the test binary is discarded. PR #455 states the mechanism with the Go source lines. `defaultlog.Replace` (`internal/testutil/defaultlog/defaultlog.go`) installs the handler and restores slog's default and the `log` package's writer, flags and prefix when the test ends; it calls `t.Setenv`, so the testing package refuses it under a parallel test or a test with a parallel ancestor.

Checked before converting (the orchestrator's three points):
1. `nvd`: the two swapping subtests are under `TestParseNVDResponse`, which called `t.Parallel`, so they swapped the process-wide logger while other tests ran. `TestParseNVDResponse` is made serial (its `t.Parallel()` removed, with a comment); its other subtests still call `t.Parallel` and run in parallel with each other. Cost: the `nvd` set took 0.17 s before and 0.21 s after (package elapsed). No test is renamed.
2. `epss`: `captureWarnings` keeps its signature, returned buffer and `slog.LevelWarn` level; only its body changes, so the export `epss.CaptureWarnings` and its four callers in `apply_batch_integration_test.go` are unchanged.
3. Each site keeps its handler and options exactly: `slog.NewTextHandler(&buf, nil)` at 10 sites and `slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn})` in `epss`.

**Tech Stack:** Go 1.27, `internal/testutil/defaultlog`.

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

**Plan review:** ✅ COMPLETED 2026-12-14 — 1 round by the area's Astra collaborator (`codex-collab` `cvert-testaudit-store-data`, turn 22, STATUS OK), plan and diff together; no conversion defects, three record corrections applied (Deviations, Discoveries, Phase 2). `plan-review-cycle` was not run: CAMPAIGN.md section 11 forbids starting Claude subagents and section 8 names Astra as the plan reviewer.
**Overall:** 1/2 phases shipped; phase 2 in progress (PR to `dev`).

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 1 — Conversion | ✅ Shipped | `2f347018` | 2026-12-14 |
| 2 — Verification and PR | 🚧 In progress | — | PR #461 (https://github.com/scarson/CVErt-Ops/pull/461), branch `claude/feed-defaultlog` |

### Deviations
- The conversion is mechanical and the orchestrator specified it, so the plan was written after it, and the Astra review covers the plan and the diff in one round.
- The break the orchestrator described ("Replace swapped back for the hand-made swap") is shown in `nvd` and `generic`, the two packages with a later test that logs through the default logger; for `ghsa`, `kev` and `epss` the capture-assertion break is given instead, as the orchestrator allowed. A first form of that break (`Replace` replaced by `Preserve`) did not compile, because the `log/slog` import became unused; the form used keeps `Replace` and gives the handler a level above every record.

### Discoveries
- Two packages have a test that logs through the default logger: `nvd` (`TestCveToCanonical_MalformedAffectedKeepsTheCVE`, "WARN skipping malformed affected array ... CVE-2024-5008") and `generic` (`TestCSAFWalk_CursorForAnotherIndexIsDiscarded` in `csaf_walk_test.go`, "WARN generic feed: cursor is for another index", found by the review; it was outside the runs of `adapter_test.go`'s tests); `test2json` attributes that parallel test's line to whichever test is running, so the line counts per test move between runs while the total does not.

## Phase 1 — Conversion

**Execution Status:** ✅ SHIPPED at `2f347018` on 2026-12-14

A one-off script replaced each three-line swap with `defaultlog.Replace(t, <the same handler>)`: 9 sites of the `origHandler` form (epss 1, ghsa 2, kev 4, nvd 2) and 2 of the `oldLogger` form (generic). `goimports` removed the imports left unused. `TestParseNVDResponse` lost its `t.Parallel()`. No `slog.SetDefault` is left in `internal/feed` tests. 34 lines removed, 24 added.

## Phase 2 — Verification and PR

**Execution Status:** 🚧 IN PROGRESS — claimed 2026-12-14 15:36Z (branch `claude/feed-defaultlog`)

1. Every test in the five `adapter_test.go` files, and `epss`'s `apply_batch_integration_test.go`, by name, before and after: `diff-cases` SAME (generic 31, ghsa 53, kev 73, nvd 68, epss 48 cases). The capture assertions pass.
2. The defect, `nvd` (PR #455's shape): a named run of `TestParseNVDResponse` and `TestCveToCanonical_MalformedAffectedKeepsTheCVE`, counting the second test's warning line in the log. With `Replace`: 2 lines. With the two `Replace` calls swapped back to the hand-made swap: 0 lines. The same in `generic`: a named run of its two swapping tests and `TestCSAFWalk_CursorForAnotherIndexIsDiscarded` shows the walk's warning 1 time with `Replace` and 0 times with the hand-made swaps. Both pairs of runs pass: the break shows output lost from the log, not a failing test; `internal/testutil/defaultlog/defaultlog_test.go` holds the executable assertion that the log package is restored. Restored with `git checkout --`.
3. Capture-assertion break, all five packages: every `Replace` handler given `&slog.HandlerOptions{Level: slog.Level(100)}`, so no record reaches the buffer; failing tests: generic 2, ghsa 2, kev 20 (subtests included), nvd 3, epss 9 (including `epss.CaptureWarnings`'s callers). Restored with `git checkout --`.
4. `--race --count 3`, lint, log, Astra review, PR, CI with `gh pr checks <n> --watch`, ready line. CI shard: `Test: Other`.
