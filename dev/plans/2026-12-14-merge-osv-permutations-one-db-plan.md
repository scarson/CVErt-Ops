# OSV advisory orders in one database: implementation plan

> **For Claude:** executed in the session that wrote it (the `store-data` session of the 2026-12-14 test-suite audit). One PR to `dev`: SD-33 of `dev/test-suite-audits/2026-12-14/inventory-internal-merge.md`, the part of U-merge-2 the orchestrator kept (messages of about 10:15 and 10:45 UTC). SD-31 was done in #373; SD-30's two tests stay on `SeedCorpus`, because they test the pipeline that produces the corpus.

**Goal:** `TestIngest_OSVAdvisoriesAllSurviveInAnyOrder` (`internal/merge/range_data_integration_test.go:57-95`) creates a new database for each of six processing orders of three advisories. Use one database, each order a named subtest with its own CVE ID and its own source IDs, and keep the comparison of the six `material_hash` values.

**Architecture:** An advisory ID already bound to another CVE is moved by `bindAdvisoryToCVE` (`internal/merge/pipeline.go:512-556`), so the orders need distinct source IDs as well as distinct CVE IDs. `material_hash` inputs (`internal/merge/hash.go:26-51`) include neither the CVE ID nor the source IDs, so the hashes of the six CVEs are comparable.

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

**Plan review:** ✅ COMPLETED 2026-12-14 — 1 round by the area's Astra collaborator (`codex-collab` `cvert-testaudit-store-data`, turn 16, STATUS OK), plan and diff together; no code findings, two record corrections applied; Astra reconstructed the three hashes of the break test from the logs. `plan-review-cycle` was not run: CAMPAIGN.md section 11 forbids starting Claude subagents and section 8 names Astra as the plan reviewer.
**Overall:** 1/2 phases shipped; phase 2 in progress (PR to `dev`).

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 1 — Change | ✅ Shipped | `00b2e24c` | 2026-12-14 |
| 2 — Verification and PR | 🚧 In progress | — | PR #424 (https://github.com/scarson/CVErt-Ops/pull/424), branch `claude/merge-osv-permutations-one-db` |

### Deviations
- The unit is small and specified by the inventory, so the plan was written after the change, and the Astra review covers the plan and the diff in one round.

### Discoveries
- Order independence of `material_hash` is enforced in several layers: `GetAllCVESources` reads `ORDER BY source_name, source_id` (`internal/store/queries/cves.sql:87`), `collapseSources` sorts by source name and ID and `unionPackages` sorts the resulting ranges (`internal/merge/sources.go:31-41,174-205`), and `ComputeMaterialHash` sorts the range keys (`hash.go:68-77`). Disabling the hash sort alone, or with the source read ordered by `ingested_at`, does not make the hash order-dependent; both the original and the new test pass under those mutations. The break test therefore injects a dependence on arrival order directly.

## Phase 1 — Change

**Execution Status:** ✅ SHIPPED at `00b2e24c` on 2026-12-14

One `testutil.NewTestDB` for the test; a `t.Run` per order, named by the order (`ghsa_pysec_bare` and so on), with CVE `CVE-2026-2%04d` (`i+2`, so the first order keeps `CVE-2026-20002`) and source IDs `GHSA-a-<i>` and `PYSEC-b-<i>`; the bare advisory's source ID is its CVE ID. The subtests run in sequence (they write the shared `hashes` map); the parent stays parallel. Assertions unchanged: 3 sources and 2 ranges per CVE, and one distinct hash across the six.

## Phase 2 — Verification and PR

**Execution Status:** 🚧 IN PROGRESS — claimed 2026-12-14 10:58Z (branch `claude/merge-osv-permutations-one-db`)

1. Before (detached worktree at `origin/dev`) and after, twice each, with `TestIngest_KeepsOneRangePerBranch` as a database-only control in the same invocation.
2. `diff-cases`: the six orders become named subtests (added 6), nothing removed or changed. The rows of the loop before were the same six orders, without names.
3. Break test, on both versions: `canonicalize` adds the first four characters of the most recently ingested source's ID to the hash's status field (`internal/merge/pipeline.go:187`), so the hash depends on which advisory arrived last. Both versions fail with "material_hash varied with processing order", with the same hashes. Restored with `git checkout --`.
4. `--race --count 3`, lint, log entry, Astra review, PR, CI with `gh pr checks <n> --watch`, ready line. CI shard: `Test: Other`.
