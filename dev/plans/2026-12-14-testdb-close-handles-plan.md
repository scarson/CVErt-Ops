# `NewTestDB` Closes Its Store Handles Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Close the two `*sql.DB` handles that every `NewTestDB` and `NewCorpusDB` database opens, at the test's cleanup, so a binary no longer keeps one pair of handles and their connection-opener goroutines per call until it exits.

**Architecture:** `cloneDB` in `internal/testutil/postgres.go` (shared by `NewTestDB` and `NewCorpusDB`) builds the superuser store and the app-role store with `store.New(pool)`, which opens a `*sql.DB` over the pool with `stdlib.OpenDBFromPool` (`internal/store/store.go:47-55`). Closing that `*sql.DB` does not close the pool (pgx v5.9.2 `stdlib/sql.go:233-237`), and `cloneDB`'s cleanups close only the pools. The fix registers one more cleanup, after the pool cleanups so that it runs before them, which closes both stores' `DB()` handles. Nothing else changes.

**Tech Stack:** Go 1.27 `database/sql`, pgx v5.9.2 `stdlib`, the campaign runner `test-targeted`.

**Campaign context:** test-suite audit of 2026-12-14, area `infra`, D8 unit 4 (the orchestrator's order in `dev/test-suite-audits/2026-12-14/DECISIONS.md`), finding INFRA-25. Design and its test: `dev/test-suite-audits/2026-12-14/inventory-db-lifecycle.md` section 5 (authoritative; this plan implements it).

---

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

**Plan review:** ✅ COMPLETED 2026-12-14 — 1 round, terminating round independent (Astra, gpt-6.3-astra, `codex-collab` session `cvert-testaudit-infra` turn 16: "executable as written"; its nil-handle guard and per-role diagnostics applied)
**Overall:** Shipped: PR #401 merged at `8aac8a16` on 2026-12-14T10:08Z with every CI job passing. Branch `claude/test-audit-testdb-close-handles` cut from `origin/dev` after PR #389 merged (`ca012670`).

The phase ships in one PR; its banner becomes ✅ SHIPPED, with the merge SHA, when the PR merges.

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 1 — Close both handles at cleanup | ✅ Shipped | `c6caf3b5` (merge `8aac8a16`) | red then green; break test red; after-run 76 cases, only additions |

### Deviations
- Task 1.1 step 2: the test returns quietly when a `-run` filter excluded its `owner` subtest (`t.Run` returns true then); the plan's guard would have failed that run. PR review turn 17.

### Discoveries
- Two `internal/api` background writes can outlast their test's cleanup (plan review turn 16): the API-key last-used update (`internal/api/middleware_auth.go:153-157`, untracked goroutine) and the SCIM audit writer, whose `Flush` the fixture never registers (`internal/api/scim_audit_test.go:65-91`). A late write fails with `closed pool` today and `sql: database is closed` after this unit. Reported to the orchestrator for the api session; not fixed here.

---

## Rules

```
BEFORE starting work:
1. Invoke /superpowers:test-driven-development
2. Read dev/testing-pitfalls.md (sections 9 and 16)
Follow TDD: write failing test → implement → verify green.
```

```
BEFORE marking this task complete:
1. Review the test against dev/testing-pitfalls.md
2. Run the tests and confirm green
If an assertion races or flakes, fix it with deterministic synchronization,
never by weakening it; if that fails, STOP and raise it to the orchestrator.
```

Campaign rules (`dev/test-suite-audits/2026-12-14/CAMPAIGN.md`, binding): tests only through `/c/Users/Sam/.local/share/toolsmith/tools/bin/test-targeted go --cwd <worktree> --pkg ./internal/testutil --run <Name>... --label infra-u4-<what> --log-dir C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/infra` (never `--db no`, never `--whole-package`); change only `internal/testutil` and this unit's docs; one implementation-log entry per commit; one plain git command per Bash call; `golangci-lint run --allow-parallel-runners ./internal/testutil/...` before the PR; every CI job passing on the final head before merge (D9).

Do NOT: add a `Close` method to `store.Store` (outside this area; the stores' `DB()` is enough); change the order of the existing cleanups; close the handles anywhere but `cloneDB`.

---

## Phase 1 — Close both handles at cleanup

**Execution Status:** ✅ SHIPPED at `c6caf3b5` on 2026-12-14 (PR #401 merged at `8aac8a16`)

### Task 1.1: Test, then the cleanup

**Files:**
- Modify: `internal/testutil/postgres.go` (`cloneDB`, the cleanups after the two pools are opened)
- Modify: `internal/testutil/postgres_test.go`

1. Baseline: run every top-level test of `internal/testutil` except `TestRyuk_ReapsOrphanedContainers` (list with `go test -list '.*' ./internal/testutil`), label `infra-u4-before`.
2. Test (red, then green), `TestNewTestDB_ClosesStoreHandlesAtCleanup` (`t.Parallel()` on the parent only): in a subtest, `db := NewTestDB(t)`, keep `db.DB()` and `db.AppStore.DB()` in outer variables, and `Ping` each once (both succeed, so the handles worked while the test ran). If `t.Run` returns false, or either kept handle is nil (a failed setup, or a subtest a `-run` filter skipped), the parent stops with `t.Fatal` before any `Ping`, as `corpus_internal_test.go:70-78` guards its handles. Each handle is checked and reported by its role (superuser, app-role), so a failure names the handle left open. After the subtest returns, `Ping` on each returns an error whose text is exactly `sql: database is closed` (`database/sql`'s unexported `errDBClosed`; not `sql.ErrConnDone`, which belongs to a `*sql.Conn`). Run it: it fails today (the `Ping` after cleanup returns a closed-pool error instead).
3. Change: in `cloneDB`, after `t.Cleanup(appPool.Close)`, construct the two stores into variables, then register
   ```go
   // Registered after the pool cleanups, so it runs before them (cleanups run
   // last-in first-out). store.New opens a *sql.DB over each pool that closing the
   // pool does not close; each keeps a connection-opener goroutine until Close.
   t.Cleanup(func() {
   	if err := superStore.DB().Close(); err != nil {
   		t.Errorf("close superuser database handle: %v", err)
   	}
   	if err := appStore.DB().Close(); err != nil {
   		t.Errorf("close app-role database handle: %v", err)
   	}
   })
   ```
   and return the `TestDB` with those two stores. `NewCorpusDB` gets the fix through `cloneDB`. Update the comment that describes `cloneDB`'s cleanup so it gives the whole sequence: both handles, then the app-role pool, then the superuser pool, then the database drop. The order is a code-review invariant: the test proves the handles are closed, not that they close before the pools.
4. Run the new test and `TestNewTestDB_IsolatedDatabasesShareOneCluster`, `TestNewTestDB_DropsDatabaseAtCleanup`, `TestNewCorpusDB_DropsDatabaseAtCleanup`, `TestNewCorpusDB_ClonesArePrivate` (green).
5. Break test (after committing the green change; restore with `git checkout -- internal/testutil/postgres.go`, tree clean before and after): close only the superuser handle; the new test fails on the app-role handle. Quote the failing line.
6. After-run: the baseline list plus the new test, label `infra-u4-after`; `test-targeted diff-cases --before <baseline> --after <after>`: only the addition.
7. Lint (0 issues), log entry, PR to `dev` titled `test(testutil): NewTestDB closes its store handles at cleanup` with the runs, case diff, break test, Astra rounds and "Full suite: not run"; plan status commit before the CI wait; then the orchestrator's ready line with the head SHA.

Commit: `test(testutil): NewTestDB closes its store handles at cleanup`, with its log entry.
