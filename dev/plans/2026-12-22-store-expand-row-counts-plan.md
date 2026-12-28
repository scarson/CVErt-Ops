# Expand tests check the event count before their row loops

**Goal:** `TestListAlertEvents_NoExpandLeavesContextNil` and `TestListAlertEvents_ExpandRuleDeletedRule` (`internal/store/alert_event_expand_test.go`) fail when `ListAlertEvents` returns no rows. Today each asserts only inside a `for _, r := range rows` loop, so an empty result passes. This is finding SD-11 (`dev/test-suite-audits/2026-12-14/inventory-internal-store.md`, section 7, "cannot-fail"), the `alert_event_expand_test.go` part. U-store-5 left it out because the file was held, first by PR #335 and then by the fan-out work, which merged as PR #540.

**Architecture:** test-only change. Before each loop, the test requires the fixture's four events (`newExpandFixture` records four with `RecordAlertEvent`) and calls `t.Fatalf` otherwise. It is like the existing check in `TestListAlertEvents_ExpandCVEAndRule`, with one difference: that check counts distinct CVE IDs through `byCVE`, while these count the returned rows themselves. Both expect four, but only the row count would also catch a duplicated row. No production change, no helper, no `internal/testutil` change.

**Tech Stack:** Go 1.27, `internal/store`, `testutil.NewTestDB`.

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

**Plan review:** ✅ COMPLETED 2026-12-22 — 1 round (Astra turn 026, plan and diff together): no findings on the change, one plan wording nit applied
**Overall:** 1/1 phases shipped; PR #573 merged at `a770bcf3` on 2026-12-22.

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 1 — count before the row loops | ✅ Shipped | `e6dcf488` | PR #573 merged at `a770bcf3` |

### Deviations
- _None yet._

### Discoveries
- _None yet._

## Phase 1 — count before the row loops

**Execution Status:** ✅ SHIPPED at `e6dcf488` on 2026-12-22 (PR #573 merged at `a770bcf3`)

Files: `internal/store/alert_event_expand_test.go` only. It was free at 2026-12-22T21:13Z (`gh pr list --base dev --state open --json number,files`).

1. Run the file's four tests by name for the case set before (`TestListAlertEvents_ExpandCVEAndRule`, `_NoExpandLeavesContextNil`, `_ExpandRuleDeletedRule`, `_ExpandRuleIsolation`).
2. In `TestListAlertEvents_NoExpandLeavesContextNil`, after each of its two `ListAlertEvents` calls (`ExpandCVE` only, then `ExpandRule` only), add `if len(rows) != 4 { t.Fatalf(...) }`. In `TestListAlertEvents_ExpandRuleDeletedRule`, add the same check after its call. Each message names the call. The loops and their assertions stay as they are.
3. Evidence:
   - The case set after, compared with `diff-cases` (expected SAME, 4 cases), under `-race -count 3`.
   - A break in `Store.ListAlertEvents` (`internal/store/alert_rule.go`) that returns no rows when exactly one expansion is requested. Both changed tests must fail. The old versions of the same two tests must pass against the same break, which proves the finding. Restore both files with `git checkout --`.
   - A second break, which the orchestrator asked for: `newExpandFixture` records three events instead of four. Both changed tests must fail on their count check. Restore the file with `git checkout --`.
   - `golangci-lint run --allow-parallel-runners ./internal/store/`.

Do NOT: change the fixture, wrap the loops in subtests (the loops are over query results, not table cases, and are not in the inventory's appendix A), or touch `alert_rule.go` beyond the temporary break. `alert_rule.go` is held by PR #566.

CI job: "Test: Store (J-Z)" (`^Test[J-Z]` in `.github/workflows/ci.yml`; the tests start with `TestList`).
