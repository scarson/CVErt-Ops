# Store corpus readers on NewCorpusDB: implementation plan

> **For Claude:** executed in the session that wrote it (the `store-data` session of the 2026-12-14 test-suite audit). One PR to `dev`, unit U-store-2 as the orchestrator assigned it (messages of about 09:13 and 10:15 UTC): move the three `internal/store` corpus readers to `testutil.NewCorpusDB`. `internal/merge` keeps `SeedCorpus`, because its tests check the pipeline that produces the corpus.

**Goal:** `TestReadCheckCandidates_EnrichmentFromCorpus`, `TestReadCheckCandidates_KEVRansomwareUseFromCorpus` (`internal/store/check_test.go`) and `TestExecuteDSLQuery_EmptySeverityLists` (`internal/store/dsl_executor_test.go`) read the corpus from a clone of the binary's corpus template (`internal/testutil/corpus.go:38-47`, PR #377) instead of seeding their own database.

**Architecture:** Replace `testutil.NewTestDB(t)` followed by `testutil.SeedCorpus(t, tdb)` with `testutil.NewCorpusDB(t)`. The adoption rules ("Adopting `NewCorpusDB`" in `dev/plans/2026-12-14-corpus-template-plan.md`, and the orchestrator's message): a converted test must not depend on a clock-written column being from its own run (`date_modified_canonical`, `date_first_seen`, `date_match_inputs_changed`, `date_epss_updated`, `ingested_at`, `first_seen_at`), nor on `feed_sync_state` or `feed_fetch_log` rows.

**Tech Stack:** Go 1.27, `internal/testutil`.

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

**Plan review:** ✅ COMPLETED 2026-12-14 — 1 round by the area's Astra collaborator (`codex-collab` `cvert-testaudit-store-data`, turn 14, STATUS OK), plan and diff together; no code findings, three record corrections applied. `plan-review-cycle` was not run: CAMPAIGN.md section 11 forbids starting Claude subagents and section 8 names Astra as the plan reviewer.
**Overall:** 2/3 phases shipped; phase 3 in progress (PR to `dev`).

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 1 — Before run | ✅ Shipped | — (runs only) | `20261214T102511Z-store-u2-before-1` |
| 2 — Conversion | ✅ Shipped | `664b3e49` | 2026-12-14 |
| 3 — Verification and PR | 🚧 In progress | — | PR #414 (https://github.com/scarson/CVErt-Ops/pull/414), branch `claude/store-corpus-db-adoption` |

### Deviations
- The unit is small and fully specified by the orchestrator, so the plan was written after the conversion, and the Astra review covers the plan and the diff in one round.

### Discoveries
- No saving on the named set: before 18.36 s and 17.80 s, after 18.18 s and 28.38 s (package elapsed; the 28.38 s run was under host load, its control test took 7.43 s against 3.92 to 4.21 s in the other runs). With only these three corpus tests in the invocation, the first `NewCorpusDB` call pays one full seed (about 14 s) and the other two wait for it, as the three seeds ran in parallel before. The change removes seeding work (two of three seeds in an unsharded package run; one across the two CI shards, which run the check tests and the DSL test in different binaries); a package-level saving is not shown here.

## Checks made before the change

- Neither check test depends on a clock-written column, `feed_sync_state` or `feed_fetch_log` (the check path queries `feed_sync_state`, `check.go:220-221,260`, but the tests discard those rows): they select a CVE by `epss_score` or by the KEV flags, read its first package row, and compare the enrichment. `checkOrg` creates its org inside the clone.
- `TestExecuteDSLQuery_EmptySeverityLists` compares sets of CVE IDs. `ExecuteDSLQuery` orders its page by `date_modified_canonical`, but the test reads one page of at most 100 and compares it as a set, so the order does not matter.

## Phase 1 — Before run

**Execution Status:** ✅ SHIPPED (runs only, no commit) on 2026-12-14

The three tests and the database-only control test `TestSetStatementTimeout_CancelsSlowQuery` in one invocation, by name.

## Phase 2 — Conversion

**Execution Status:** ✅ SHIPPED at `664b3e49` on 2026-12-14

Three call sites, exactly: `check_test.go:440,475`, `dsl_executor_test.go:324`.

## Phase 3 — Verification and PR

**Execution Status:** 🚧 IN PROGRESS — claimed 2026-12-14 10:28Z (branch `claude/store-corpus-db-adoption`)

1. Timing: after, before (detached worktree at `origin/dev`), after, each with the control test.
2. `diff-cases`: SAME.
3. `--race --count 3`: PASS (`20261214T102723Z-store-u2-race3`).
4. Break tests, restored with `git checkout --`: `NewCorpusDB` swapped back to `NewTestDB` in each file. `check_test.go:456` and `:484`, "find a seeded CVE ...: sql: no rows in result set"; `dsl_executor_test.go:351`, "corpus has 0 visible CVEs".
5. `golangci-lint run --allow-parallel-runners ./internal/store/...`: 0 issues.
6. Implementation-log entry; Astra review; PR to `dev`; CI with `gh pr checks <n> --watch`; ready line to the orchestrator. CI shards: the two check tests run in `Test: Store (J-Z)`, the DSL test in `Test: Store (A-I)`.
