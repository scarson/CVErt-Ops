# Digest tests seed their CVEs through the merge

**Goal:** the `TestDigestCVEs*` tests in `internal/store/notification_delivery_test.go` stop writing `cves` rows with raw SQL. This is the `notification_delivery_test.go` part of finding SD-13 (`dev/test-suite-audits/2026-12-14/inventory-internal-store.md`, section 7), together with `TestDigestCVEs_TotalCountBeyondLimit`, which the orchestrator added on 2026-12-22. The reason is the raw-insert rule in `dev/testing-pitfalls.md` section 7 (test data must flow through production code paths), not speed. The same PR removes the local `countPendingDeliveries`, part of SD-6.

**Architecture:** test-only change. CVEs go in through `TestDB.IngestCVEs`, which runs `merge.Ingest`. Where a test needs a chosen `date_modified_canonical`, `TestDB.SetModifiedCanonical` sets it afterwards. No production change and no `internal/testutil` change.

**Tech Stack:** Go 1.27, `internal/store`, `testutil.TestDB`.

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

**Plan review:** ✅ COMPLETED 2026-12-25 — 1 round (Astra turn 028, plan and diff together): one should-fix (GHSA does not store lowercase severity) and one nit (row mappings in the PR body), both applied
**Overall:** 1/1 phases shipped; PR #585 merged at `918e0d32` on 2026-12-25.

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 1 — digest CVEs through the merge | ✅ Shipped | `f2f514da`, `26e6353b`, `2f187208` | PR #585 merged at `918e0d32` |

### Deviations
- Phase 1, step 3: this file's three `mustCreateAlertRule` and five `setOrgSuspended` calls also moved to the `TestDB` methods, once PR #574 had merged (orchestrator's decision).

### Discoveries
- `internal/store/dsl_executor_test.go:98` also says GHSA stores lowercase severity. The adapter uppercases it (`internal/feed/ghsa/adapter.go:406-410`). Fixed in the next unit, `dev/plans/2026-12-25-store-remove-local-rule-helpers-plan.md`.

## Phase 1 — digest CVEs through the merge

**Execution Status:** ✅ SHIPPED at `f2f514da`, `26e6353b`, `2f187208` on 2026-12-25 (PR #585 merged at `918e0d32`)

Files: `internal/store/notification_delivery_test.go` only. No open PR changed it at 2026-12-25T08:42Z. Check again before pushing.

1. Run the seven `TestDigestCVEs*` tests and `TestUpsertDelivery_CreatesThenDebounces` by name for the case set and timing before.
2. Replace the nine raw `INSERT INTO cves` statements, which are in five tests, and the 503 `SeedTestCVE` calls of `TestDigestCVEs_TotalCountBeyondLimit`.
   - `IngestCVEs` accepts only canonical CVE IDs, so IDs such as `CVE-2025-SORT-HIGH` become numeric ones.
   - `TestDigestCVEs_StatusFilter` and `TestDigestCVEs_SeverityMatchesStoredCase` ingest each CVE from a feed that their comments name for that value: NVD `Rejected`, MITRE `REJECTED`, KEV with no status; NVD and MITRE uppercase severities, and a custom feed's lowercase one. The old comment named GHSA for lowercase, but its adapter uppercases severity. The merge stores both fields in the source's own case.
   - A merge stamps `date_modified_canonical` with the current time, as the raw inserts did. `SetModifiedCanonical` sets the one old CVE in `TestDigestCVEs`, and the shared stamp in the total-count test.
3. Move the two `countPendingDeliveries` calls to `s.CountPendingDeliveries` and delete the local helper, which has no other caller in this package.
4. Leave `TestDigestCVEs_ExcludesSentVersions` alone. It uses `SeedTestCVE` for two rows and is not in SD-13.
5. Evidence:
   - The case set after, by `diff-cases` (expected SAME), and `-race -count 3`.
   - Timing of `TestDigestCVEs_TotalCountBeyondLimit`, before and after alternating, with a control test in the same run. If it gets more than about 2 s slower, tell the orchestrator before opening the PR.
   - A break in `internal/store/digest_query.go` for each converted test: the period's start, the status filter, the case folding of status and of severity, the sort, and the total count.
   - `golangci-lint run --allow-parallel-runners ./internal/store/`.

CI jobs: "Test: Store (A-I)" for the `TestDigestCVEs*` tests and "Test: Store (J-Z)" for `TestUpsertDelivery_CreatesThenDebounces`.
