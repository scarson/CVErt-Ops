# Store tests use only the TestDB rule and suspension helpers

**Goal:** delete the local `mustCreateAlertRule` and `setOrgSuspended` in `internal/store`'s tests. This is the last part of finding SD-6 (`dev/test-suite-audits/2026-12-14/inventory-internal-store.md`, section 7, "helper": helpers duplicated between packages).

**Architecture:** test-only change. Every remaining call moves to `TestDB.MustCreateAlertRule` or `TestDB.SetOrgSuspended` (`internal/testutil/must.go`, PR #413), which behave the same. No production change and no `internal/testutil` change.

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

**Plan review:** ✅ COMPLETED 2026-12-25 — 1 round (Astra turn 030, plan and diff together): no blockers or should-fixes, one wording nit on the log applied
**Overall:** 1/1 phases shipped; PR #589 merged at `fec972e8` on 2026-12-25.

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 1 — move the calls, delete the helpers | ✅ Shipped | `f0212cde` | PR #589 merged at `fec972e8` |

### Deviations
- _None yet._

### Discoveries
- `TestListAlertRules_StatusFilter` (`internal/store/alert_rule_test.go`) checks the rules returned for `status=active` only inside a loop, so a filter that returns nothing passes. It was there before this unit and is not fixed here. Fixed in the next unit, `dev/plans/2026-12-25-store-loop-only-assertions-plan.md`.

## Phase 1 — move the calls, delete the helpers

**Execution Status:** ✅ SHIPPED at `f0212cde` on 2026-12-25 (PR #589 merged at `fec972e8`)

Files, none in an open PR at 2026-12-25T09:01Z:

| File | `mustCreateAlertRule` | `setOrgSuspended` |
|---|---|---|
| `alert_rule_test.go` | 56 | 11 |
| `alert_event_suspension_test.go` | 4 | 3 |
| `alert_event_fanout_test.go` | 1 | 2 |
| Total | 61 | 16 |

1. Run every test of the three files, and `TestExecuteDSLQuery_SeverityMatchesStoredCase`, by name for the case set before.
2. Move the calls and delete both helpers, with the `// helpers` heading that then labels nothing. `SetOrgSuspended` takes a context, where the local helper used `context.Background()`. Every call passes its test's `ctx`, and none of those carries a deadline or is cancelled.
3. In `dsl_executor_test.go`, correct the comment of `TestExecuteDSLQuery_SeverityMatchesStoredCase`. It says GHSA stores lowercase severity, but the adapter uppercases it (`internal/feed/ghsa/adapter.go:406-410`), and only a custom feed keeps its source's case. Rename the row `CVE-2024-GHSA` to `CVE-2024-CUSTOM`. Its `SeedTestCVE` calls stay.
4. Evidence: the case set after (expected SAME) under `-race -count 3`; one break per shared helper that these tests must catch; lint.

CI jobs: "Test: Store (A-I)" and "Test: Store (J-Z)".
