# Fixture transport: a private clone of the default transport Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** `testutil.newFixtureTransport`, behind `NewFixtureClient`, forwards through its own clone of `http.DefaultTransport`. Then no other test's `httptest.Server.Close` can fail its round trips with "http: CloseIdleConnections called". This is the fix `reroute.To` got in PR #470.

**Architecture:** One line in `newFixtureTransport` (`internal/testutil/fixturetransport.go`): `next` becomes `http.DefaultTransport.(*http.Transport).Clone()`. Its doc comment gives the reason, with Go source lines. One serial regression test goes through `NewFixtureClient`. `NewURLRewriteTransport` and its 11 direct callers over `http.DefaultTransport` do not change. Its use inside `NewFixtureClient` (`fixturetransport.go:20`) gets the private fixture transport.

**Tech Stack:** Go 1.27.5, standard library (`net/http`, `net/http/httptrace`).

**Context:**
- **The cause.** It is the same as in `dev/plans/2026-12-14-reroute-private-transport-plan.md`:
  - `httptest.Server.Close` closes the default transport's idle connections (`net/http/httptest/server.go:515`).
  - For a bodyless response, `readLoop` pools the connection (`net/http/transport.go:2561`) before handing the response to `RoundTrip` (`:2568`).
- **The decision.** The orchestrator decided on 2026-12-14 to fix the sites that get bodyless responses in parallel tests (decision D15 in `dev/test-suite-audits/2026-12-14/DECISIONS.md`, fixing only the shared-transport sites that get bodyless responses). This covers two sites:
  - `internal/testutil/fixtureclient_test.go:31`, a 204 through `NewFixtureClient`;
  - `internal/testutil/fixturetransport_test.go:18-35`, a 204 through `newFixtureTransport`.

  The feed User-Agent tests went to `store-data`; the SCIM and MCP sites went to `api`.
- **Out of scope:** `NewURLRewriteTransport`, whose callers pass `http.DefaultTransport` and get bodies.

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

**Plan review:** ✅ COMPLETED 2026-12-14 — 1 round, independent (Astra, gpt-6.3-astra, `codex-collab` session `cvert-testaudit-infra` turn 46), verdict mergeable. No blocker. Both should-fix findings were applied: the `ContentLength == 0` check, and the probe's base and what it counts. Both nits were applied: the cost wording, and citations and scope.
**Overall:** 1/1 phases shipped; PR #480 merged as `9d128523`.

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 1 — Private clone, regression test, evidence | ✅ Shipped | `989d885a` | PR #480 https://github.com/scarson/CVErt-Ops/pull/480 merged at `9d128523` |

### Deviations
- Task 1.1: the regression test and the fix were written and run (red, then green) before this plan was written. The fix is the one approved for `reroute.To` and repeated here. Astra reviews the plan and the diff together.

### Discoveries
- The corpus digest now covers 57 tables, not the 55 recorded for PR #446. Migrations merged since added two tables. The before and after runs here are on the same base, `c506a1a1`.

## Phase 1 — Private clone, regression test, evidence

**Execution Status:** ✅ SHIPPED at `989d885a` on 2026-12-14
(PR #480 merged at `9d128523`)

### Task 1.1: The regression test, then the fix

**Files:**
- Modify: `internal/testutil/fixturetransport.go` (`newFixtureTransport` and its comment)
- Test: `internal/testutil/fixtureclient_test.go` (`TestNewFixtureClient_SurvivesCloseIdleConnectionsOnTheDefaultTransport`)

**The test** follows `TestTo_SurvivesCloseIdleConnectionsOnTheDefaultTransport`:
- A fixture server answers 204 with no body.
- An `httptrace` `PutIdleConn(nil)` hook calls `http.DefaultTransport.(*http.Transport).CloseIdleConnections()`, as `httptest.Server.Close` does. Go calls the hook inside the gap (`transport.go:2469-2481`).
- 500 requests go through `NewFixtureClient`. Every one must succeed with a 204 whose `ContentLength` is 0. `readLoop` takes the bodyless branch only when `ContentLength` is 0 (`transport.go:2539`).
- The hook must have run.
- The test is serial.
- Its request names the original upstream, `https://services.nvd.nist.gov/x`. The client rewrites that to the fixture server and refuses every other host (`fixturetransport.go:55-63`), so a broken rewrite fails with a refusal instead of reaching the network.

BEFORE marking this task complete: if any assertion races or flakes, fix the synchronization; never weaken or remove the assertion.

### Task 1.2: Evidence

**Results** (Windows, Go 1.27.5; logs in `C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/infra/`, base `c506a1a1`, except the probe's before column, at `563da500`. `fixturetransport.go` and `goldenserver.go` are identical between the two):

| Check | Before | After |
|---|---|---|
| Probe through `NewFixtureClient`, 3,000 bodyless requests, counting "CloseIdleConnections called" failures (`probe-helpers-gap*.jsonl`) | 377 | 0 |
| Probe control: `NewURLRewriteTransport` over `http.DefaultTransport`, unchanged, same count | 417 | 376 |
| Regression test, `-race` | failed 20 of 20 runs (`*-fixture-regression-before.jsonl`) | passed 200 of 200 runs (`*-fixture-regression-after.jsonl`) |
| Case sets: golden tests of epss, mitre, msrc, nvd and redhat, and testutil's fixture, corpus, seed and bulk tests, 53 cases | — | SAME in each (`fixture-cases-summary.txt`) |
| Corpus digest, every table's row count and 64-bit digest prefix | 57 lines | identical (`fixture-digest-before.txt`, `fixture-digest-after.txt`) |
| Connections dialled by one `SeedCorpus`, in the measured runs | 8 | 8 |
| Lint, `./internal/testutil/...` | — | 0 issues (`fixture-lint.txt`) |

**What 8 clones per corpus seed cost.**
- **Eight transport allocations per seed.** `seedcorpus.go` makes 8 fixture clients, one per feed, each with its own `*http.Transport`.
- **No extra dials in the measured runs.** The seed fetches the feeds one after another (`seedcorpus.go:81-105`), and each fetcher closes its own server before returning (`:175`, `:214`, `:234`, `:257`, `:275`, `:287`, `:301`, `:328`). So the shared pool never carried a connection from one feed to the next. Both versions dialled 8 connections per seed, counted by a dialer that every clone inherits through `Clone` (`transport.go:344-359`). The measurement does not guarantee exactly 8 under every scheduling.
- **Nothing left behind.** 0 connection goroutines remained 100 ms after the seed, in both versions. With the shared transport, 2 remained right at the end of the seed.
