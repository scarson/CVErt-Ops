# Store setup ingest helpers on TestDB.MustIngest: implementation plan

> **For Claude:** executed in the session that wrote it (the `store-data` session of the 2026-12-14 test-suite audit). One PR to `dev`: the merge part of U-store-3 as the orchestrator decided it (option (a), message of about 11:40 UTC). `internal/merge` keeps its one local `mustIngest`, because there the ingest is the behaviour under test and `MustIngest` labels a failure "setup"; nothing is duplicated there since PR #388. `MustIngest` goes only into the store helpers where the ingest is setup.

**Goal:** `ingestPatch` (`internal/store/check_test.go`), `ingestBareCVE` (`cve_fix_first_seen_test.go`) and `ingestFixStatusPatch` (`fix_status_test.go`) merge through `TestDB.MustIngest` (`internal/testutil/must.go:57-64`) instead of their own `merge.Ingest` call and `t.Fatalf`. No production code changes.

**Architecture:** `MustIngest(t, ctx, patch, source)` calls `merge.Ingest` on the superuser store and fails the test with `t.Fatalf`, as the three helpers do; only the message text changes ("setup: Ingest(cve, source s, advisory a): ..."). Each helper passes the same context (`context.Background()`, or `ingestBareCVE`'s `ctx`) and the same source.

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

**Plan review:** ✅ COMPLETED 2026-12-14 — 1 round by the area's Astra collaborator (`codex-collab` `cvert-testaudit-store-data`, turn 19, STATUS OK), plan and diff together; no correctness findings, one wording correction applied. `plan-review-cycle` was not run: CAMPAIGN.md section 11 forbids starting Claude subagents and section 8 names Astra as the plan reviewer.
**Overall:** 1/2 phases shipped; phase 2 in progress (PR to `dev`).

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 1 — Conversion | ✅ Shipped | `e719db4f` | 2026-12-14 |
| 2 — Verification and PR | 🚧 In progress | — | PR #441 (https://github.com/scarson/CVErt-Ops/pull/441), branch `claude/store-ingest-helpers-mustingest` |

### Deviations
- The change is small and the orchestrator specified it, so the plan was written after it, and the Astra review covers the plan and the diff in one round.

### Discoveries
- _None._

## Phase 1 — Conversion

**Execution Status:** ✅ SHIPPED at `e719db4f` on 2026-12-14

- `ingestPatch`: 44 calls, in `check_test.go`, `check_below_test.go`, `cve_version_ranges_test.go` and the held `alert_event_activation_test.go` and `alert_rule_test.go`. It keeps its signature (its callers include held files) and its body calls `tdb.MustIngest(t, context.Background(), patch, source)`. The `merge` import of `check_test.go` became unused and is removed.
- `ingestBareCVE`: builds the patch itself, so it stays; its body calls `tdb.MustIngest(t, ctx, ..., merge.SourceNVD)`.
- `ingestFixStatusPatch(t, tdb, patch, source)`: the patch and source in `MustIngest`'s order, with the store as an argument and `context.Background()` inside, all 10 calls in `fix_status_test.go` (unheld), so the calls use `tdb.MustIngest(t, context.Background(), patch, source)` and the helper is deleted.
- No caller is inside a goroutine.

## Phase 2 — Verification and PR

**Execution Status:** 🚧 IN PROGRESS — claimed 2026-12-14 11:50Z (branch `claude/store-ingest-helpers-mustingest`)

1. Every test in the seven files that call the three helpers (78 tests, 86 cases), by name, before and after: `diff-cases` SAME.
2. Break test: the `cve_sources` upsert names a missing column (`internal/store/generated/cves.sql.go:1217`); a caller of each helper fails at setup: `check_test.go:504` (`ingestPatch`), `cve_fix_first_seen_test.go:56` (`ingestBareCVE`), `fix_status_test.go:87` (former `ingestFixStatusPatch`), each "setup: Ingest(...): merge: upsert cve_sources: ERROR: column ...". Restored with `git checkout --`.
3. `--race --count 3`, lint, log, Astra review, PR, CI with `gh pr checks <n> --watch`, ready line. Shards: both store shards; no test is added or renamed.
