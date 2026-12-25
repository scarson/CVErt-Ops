# Store tests that assert only inside a loop check the row count first

**Goal:** no test in `internal/store` passes because the query result it loops over is empty. This is the pattern of finding SD-11 (`dev/test-suite-audits/2026-12-14/inventory-internal-store.md`, section 7, "cannot-fail"). `TestListAlertRules_StatusFilter` turned up in PR #589, and the orchestrator asked for a search of the whole package.

**Architecture:** test-only change. Each test requires the fixture's row count before its loop. No production change, no helper and no `internal/testutil` change.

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

**Plan review:** ✅ COMPLETED 2026-12-25 — 1 round (Astra turn 031, plan and diff together): two should-fixes (two more gaps, in shapes the search cannot see) and one nit on the log, all applied
**Overall:** 1/1 phases shipped; PR #592 merged at `13fa6020` on 2026-12-25.

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 1 — count checks before the loops | ✅ Shipped | `723e0272`, `498f9e66` | PR #592 merged at `13fa6020` |

### Deviations
- Phase 1: two tests were added after Astra turn 031. Their checks were skipped, or passed, when a lookup found nothing. See the second table in Phase 1.

### Discoveries
- _None yet._

## The search

The inventory has no command for this pattern: its `awk` search (appendix A) finds table loops without `t.Run`, and SD-11 came from reading. So the search on dev `fec972e8` had three parts, and every hit was read:

1. Loops over a variable whose body reports a failure, where the function never takes that variable's length: 41 hits.
2. Loops over a call's result with no length or equality check between the assignment and the loop. This finds a check made on an earlier value of a reused variable: 15 hits, none a gap that part 1 had missed.
3. Loops that range directly over a call, and `for rows.Next()` loops that report failures.

Most hits range over fixtures or goroutine results, or sit beside a check that fails on an empty result: a `found` flag, or a comparison of the whole list.

## Phase 1 — count checks before the loops

**Execution Status:** ✅ SHIPPED at `723e0272` and `498f9e66` on 2026-12-25 (PR #592 merged at `13fa6020`)

No open PR changed these files at 2026-12-25T09:11Z (`gh pr list`); PR #539 holds `org_test.go`, `org_invitation_accept_test.go` and `scim_users_test.go`, where the search found no instance.

| Test | Check added | What an empty result hid |
|---|---|---|
| `TestListAlertRules_StatusFilter` | exactly the one active rule, by ID | the status filter returning nothing |
| `TestRenewDBSCSession_NewerSession`, "live newer session ends the refreshing session" | 1 refresh token | the check that the token is retired |
| `TestReadCheckCandidates_CPERowsBelowKeyLimit` | 6 listed advisories | the check of each advisory's reason |
| `TestListFeedFetchLogsPaginated/fields` | 4 nvd logs | the check of each log's own counts |
| `TestReplaceWatchlistItems_SameListChangesNothing` | 2 live items | the check that row IDs are unchanged |

Two more, found by Astra turn 031. They are not loops, but an empty result passed them in the same way:

| Test | Check added | What a missing row hid |
|---|---|---|
| `TestRegisterDBSCKey_RefreshToken/another_session's_token` | the presented token must be found and belong to another session | the check that the other session is unchanged |
| `TestReplaceWatchlistItems_ReaddedItemIsNewRow` | both row IDs must be found | the comparison of the two IDs |

A second search for both shapes (an unchecked map lookup that is compared, and an `if` on an optional result that guards assertions) found no other instance.

Left alone: `TestDeleteWatchlist_DeletesItems` (`watchlist_test.go:545`). Its loop has no check, but the same test later requires exactly three rows for the same list, so an empty result already fails it.

Evidence: the case set (expected SAME) under `-race -count 3`; for each test, a break that empties the result, run against the new and the old version (new red, old green); for the status filter, also a break that returns every rule; lint.

CI jobs: "Test: Store (J-Z)" (all seven tests start with `TestL` or `TestR`).
