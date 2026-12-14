# Watchlist store tests: checked setup error and new(expr) for string pointers: implementation plan

> **For Claude:** executed in the session that wrote it (the `store-data` session of the 2026-12-14 test-suite audit). One PR to `dev`: what is left of U-store-1 in the files PR #369 released (`watchlist_test.go`, `watchlist_replace_test.go`, `org_read_only_tx_test.go`), the orchestrator's message of about 10:15 UTC. #369 moved the `CreateWatchlistItem` calls, which already checked their errors, into a fixture helper (`mustAddWatchlistItem`); one SD-4 site and SD-6's `strPtr` remain. `org_read_only_tx_test.go` has neither.

**Goal:** Check the `DeleteWatchlist` error at `internal/store/watchlist_test.go:607` (SD-4), and replace `strPtr` (`watchlist_test.go:639`) with `new(expr)` in its 35 calls across `watchlist_test.go`, `watchlist_replace_test.go` and `saved_search_test.go`, then delete it (SD-6). No production code changes.

**Architecture:** Test-only edits. Every `strPtr` argument is a `string`, so `new(x)` has type `*string`, as `strPtr(x)` did.

**Tech Stack:** Go 1.27 (`new(expr)` since Go 1.26).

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

**Plan review:** ✅ COMPLETED 2026-12-14 — 1 round by the area's Astra collaborator (`codex-collab` `cvert-testaudit-store-data`, turn 15, STATUS OK), plan and diff together; no code findings, two record corrections (one applied here; the other is the count in commit `0fcfad0d`'s message, 25 where 35 is right, corrected in the PR body). `plan-review-cycle` was not run: CAMPAIGN.md section 11 forbids starting Claude subagents and section 8 names Astra as the plan reviewer.
**Overall:** 1/2 phases shipped; phase 2 in progress (PR to `dev`).

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 1 — Changes | ✅ Shipped | `0fcfad0d` | 2026-12-14 |
| 2 — Verification and PR | 🚧 In progress | — | PR #417 (https://github.com/scarson/CVErt-Ops/pull/417), branch `claude/store-watchlist-setup-strptr` |

### Deviations
- The unit is small and was specified by the orchestrator, so the plan was written after the change, and the Astra review covers the plan and the diff in one round.

### Discoveries
- _None yet._

## Phase 1 — Changes

**Execution Status:** ✅ SHIPPED at `0fcfad0d` on 2026-12-14

- `watchlist_test.go:607`: `if err := s.DeleteWatchlist(...); err != nil { t.Fatalf("DeleteWatchlist: %v", err) }`.
- Every `strPtr(` becomes `new(` (26 in `watchlist_test.go`, 8 in `watchlist_replace_test.go`, 1 in `saved_search_test.go`, the definition excluded; several lines hold two calls); the definition and its comment are deleted. No other file in `internal/store` uses `strPtr`.

## Phase 2 — Verification and PR

**Execution Status:** 🚧 IN PROGRESS — claimed 2026-12-14 10:42Z (branch `claude/store-watchlist-setup-strptr`)

1. Before (detached worktree at `origin/dev`) and after runs of the 51 tests in the three files, by name; `diff-cases` SAME.
2. `--race --count 3`.
3. Break test: a break test for the newly checked error (asked by the orchestrator): `SoftDeleteWatchlist` given a column that does not exist (`internal/store/generated/watchlist.sql.go:302`) makes the test fail at the new check, `watchlist_test.go:608: DeleteWatchlist: delete watchlist: ERROR: column "deleted_at_broken" of relation "watchlists" does not exist`; restored with `git checkout --` (`20261214T105315Z-store-wl-break-delete`).
4. `golangci-lint run --allow-parallel-runners ./internal/store/...` clean.
5. Log entry, Astra review, PR, CI with `gh pr checks <n> --watch`, ready line to the orchestrator. CI shards: tests starting with A to I run in `Test: Store (A-I)`, the rest in `Test: Store (J-Z)`; no test is added or renamed.
