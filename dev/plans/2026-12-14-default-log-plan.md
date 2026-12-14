# Default logger replacement Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** One correct way for tests to replace the process-wide default logger and restore it. It must restore the standard `log` package as well as slog, and refuse a parallel test. It lives in a standard-library-only package that in-package feed adapter tests can import, and `testutil.CaptureDefaultLog` uses it.

**Architecture:** New package `internal/testutil/defaultlog`, which imports only the standard library:
- **`Preserve(t)`** snapshots `slog.Default()`, `log.Writer()` and `log.Flags()`, and restores all three at cleanup. It calls `t.Setenv`, so the testing package refuses a parallel caller.
- **`Replace(t, handler)`** is `Preserve` followed by `slog.SetDefault(slog.New(handler))`.

`testutil.CaptureDefaultLog` keeps its API, and calls `defaultlog.Replace` with its own handler.

**Tech Stack:** Go 1.27.5, standard library only for the new package.

**Context:**
- **The defect.** The test-suite audit of 2026-12-14 found it in `internal/api`: the api session showed `TestMCPHTTP` printing 79 server lines alone, and 0 when run after a test that swapped the logger by hand.
  - `slog.SetDefault` with a handler other than slog's own default also redirects the standard `log` package to that handler and clears its flags.
  - Restoring slog's default afterwards does not undo that. slog's default handler writes through the `log` package, so every later default-logger line in the binary goes to the swapped-in handler's discarded buffer.
  - `internal/testutil/logcapture.go:84-90` already restores the `log` package.
- **The work.** The orchestrator assigned this as an infra helper unit at 15:05 UTC, after unit 6 (PR #453).
- **Out of scope:** converting the 13 hand-made sites. The feed sites go to `store-data`; config and `cmd/cvert-ops` go to `alert-notify`.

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

**Plan review:** ⬜ NOT RUN
**Overall:** Not started. Branch `claude/test-audit-default-log` cut from `origin/dev` at `90bd6af3`.

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 1 — The package, its tests, and CaptureDefaultLog on top | ⬜ Not started | — | — |

### Deviations
- _None yet._

### Discoveries
- _None yet._

## The 13 sites, and who can import what

These were read on `origin/dev` at `90bd6af3`, 2026-12-14. No site restores the `log` package (`log.SetOutput` appears in none of the seven files), so every one has the defect.

| Site | Package of the test | Can it import `testutil`? | Parallel? | Uses |
|---|---|---|---|---|
| `cmd/cvert-ops/encryption_sentinel_test.go:226-233` | `main` (already imports `testutil`) | yes | no | `Preserve`: the code under test (serve and worker) replaces the logger, and the test only restores slog and `logLevel` |
| `internal/config/reloadable_test.go:137-138` | `config` | yes | no | `Replace` |
| `internal/feed/generic/adapter_test.go:161-162`, `:832-833` | `generic` | yes | no; the comment there says "No t.Parallel()" | `Replace` |
| `internal/feed/epss/adapter_test.go:210-211` (`captureWarnings`, 6 callers, all serial) | `epss` | **no** | no | `Replace` |
| `internal/feed/ghsa/adapter_test.go:1369-1370`, `:1416-1417` | `ghsa` | **no** | no | `Replace` |
| `internal/feed/kev/adapter_test.go:746`, `:784`, `:847`, `:1317` | `kev` | **no** | no | `Replace` |
| `internal/feed/nvd/adapter_test.go:491-492`, `:573-574` | `nvd` | **no** | **yes**: the subtests are not parallel, but their parent `TestParseNVDResponse` calls `t.Parallel()`, so they swap the global during the parallel phase | `Replace`, which panics there until the parent is made serial |

Why the "no" rows cannot import `testutil`: `go list -deps ./internal/testutil` includes `internal/feed/{epss,ghsa,kev,nvd}`, through `seedcorpus.go`. An in-package test of one of those importing `testutil` would close a cycle. It contains no `internal/config`, `internal/feed/generic` or `cmd/cvert-ops`; the one "config" in the list is `testcontainers-go`'s own internal package.

**Migration note for the adopters.** At the nvd sites, `Replace` panics through `t.Setenv`, because the parent is parallel. The adopter must make `TestParseNVDResponse` serial, or move the two subtests into their own serial test. That is the point of the guard: today those two subtests change a global while other tests run.

## Why a package, not 13 inline restores

A correct inline restore is five lines, not three:
- snapshot `slog.Default()`, `log.Writer()` and `log.Flags()`;
- `t.Setenv` as the parallel guard;
- restore all three in `t.Cleanup`.

All 13 hand-written copies on `dev` restore slog only, so the subtlety was missed every time. One implementation, which `CaptureDefaultLog` also uses, removes the duplicate in `testutil`. The leaf is needed only because four of the packages cannot import `testutil`. It sits beside `internal/testutil/reroute`, for the same reason.

## Design

`internal/testutil/defaultlog/defaultlog.go`, with ABOUTME lines:

```go
// Package defaultlog replaces the process-wide default slog logger for one
// test and restores it, together with the standard log package that
// slog.SetDefault redirects. It imports only the standard library, so the
// in-package tests of packages that internal/testutil imports can use it.
package defaultlog

// Preserve restores, when t ends, the default slog logger and the standard
// log package's writer and flags as they are now. Use it when the code under
// test replaces the default logger. The default logger is shared by every
// test in the binary, so Preserve refuses a parallel test: its t.Setenv call
// panics in a test that called t.Parallel, and t.Parallel panics after it.
func Preserve(t testing.TB)

// Replace makes handler the default slog logger's handler until t ends, then
// restores what Preserve restores. slog.SetDefault with any handler but slog's
// own also points the standard log package at that handler and clears its
// flags. Restoring slog alone would leave the log package, and slog's default
// handler, which writes through it, sending every later line to handler.
func Replace(t testing.TB, handler slog.Handler)
```

Implementation:
- **`Preserve`:**
  1. `t.Helper()`.
  2. `t.Setenv("CVERT_OPS_TEST_REPLACES_DEFAULT_LOGGER", "1")`. The name is the one `CaptureDefaultLog` sets today, so a test calling both gets one guard.
  3. Snapshot `prev, w, f := slog.Default(), log.Writer(), log.Flags()`.
  4. `t.Cleanup(func(){ slog.SetDefault(prev); log.SetOutput(w); log.SetFlags(f) })`. The order matters: `slog.SetDefault` with a non-default handler sets the `log` writer and flags, so they are restored after it.
- **`Replace`:** `t.Helper()`, `Preserve(t)`, then `slog.SetDefault(slog.New(handler))`.

`internal/testutil/logcapture.go`:
- `CaptureDefaultLog` keeps its signature and behaviour. It replaces its `t.Setenv`, snapshot and cleanup with `defaultlog.Replace(t, logpkg.NewHandler(handler))`.
- Its doc comment's paragraph on the `log` package points to `defaultlog` for the restore.
- Its `log` import goes if nothing else uses it.

## Phase 1 — The package, its tests, and CaptureDefaultLog on top

**Execution Status:** ⬜ NOT STARTED

### Task 1.1: Tests first, then the package

BEFORE starting work:
1. Invoke /superpowers:test-driven-development
2. Read `dev/testing-pitfalls.md`

**Files:**
- Create: `internal/testutil/defaultlog/defaultlog.go`
- Create: `internal/testutil/defaultlog/defaultlog_test.go`, in package `defaultlog_test`, with no database

**Order independence.** The test file declares `var initialDefault = slog.Default()` at package level. It is evaluated at package initialization, before any test runs, so it is slog's own default logger whatever any test does later. Each behaviour test, run under an outer `defaultlog.Preserve(t)` so it leaves nothing behind, first sets a known baseline:
- `slog.SetDefault(initialDefault)`, which leaves the `log` package alone, since its handler is slog's own;
- `log.SetOutput(&real)`, a buffer standing in for the real output;
- `log.SetFlags(0)`.

None of the tests calls `t.Parallel`; they cannot, by design.

**Tests:**
- **A later default-logger line reaches the real output.** This is the test that matters:
  1. Set the baseline, then run a subtest that calls `Replace(t, slog.NewTextHandler(&capture, nil))` and logs `slog.Info("inside")`.
  2. After the subtest returns, so its cleanup has run, log `slog.Info("after replace")` and `log.Print("after replace, log package")`.
  3. `real` contains both "after" lines, and `capture` contains "inside" and neither "after" line.
- **Everything is restored exactly.** From the baseline, with the flags set to `log.LstdFlags|log.Lshortfile`, a subtest runs `Replace` and changes nothing else. Afterwards `slog.Default()` is the baseline logger (pointer equality), `log.Writer()` is `&real`, and `log.Flags()` is the baseline flags.
- **`Preserve` restores what the code under test replaced.** A subtest calls `Preserve(t)`, then does what the serve and worker commands do: `slog.SetDefault(slog.New(slog.NewJSONHandler(&other, nil)))`. After it, the same three are restored, and a later `slog.Info` reaches `real`, not `other`.
- **A parallel test is refused.** A subtest calls `t.Parallel()`, then `Replace`, inside a `defer recover()`. The recovered panic is non-nil and mentions `t.Parallel`. Run the panic subtest last, so its parallel phase cannot overlap the others; it is the only parallel subtest in the package, and its parent waits for it.

Write the tests, run them red (undefined `defaultlog`), implement, and run them green.

### Task 1.2: CaptureDefaultLog on top

**Files:** Modify `internal/testutil/logcapture.go`, `CaptureDefaultLog` only.

Use `defaultlog.Replace` as in Design. The `CapturedLog` type, `LogFormat`, `JSONRecords` and the format switch do not change.

### Task 1.3: Evidence

- **Package tests:** the package needs no database, so they run whole, with `-race`.
- **`CaptureDefaultLog` callers, unchanged in behaviour.** Before- and after-runs of a named set, compared with `diff-cases`, which must report SAME:
  - `internal/worker` `TestRunStaleRecovery_ErrorContinues`;
  - `internal/merge` `TestIngest_LongPackageNameIsLeftOut`;
  - `internal/secure` `TestSecurityEventWriter_WritesEvent`;
  - `internal/api` `TestResendVerification_LogRecordNamesCaller` and `TestMFAChallenge_LogRecordNamesCaller`;
  - `cmd/cvert-ops` `TestRunMigrate_RunsWithoutEncryptionKey`.
- **Breaks:**
  1. **`Preserve`'s cleanup restores slog only,** dropping `log.SetOutput` and `log.SetFlags`. The later-line test fails, because "after replace" lands in `capture`, and the exact-restore test fails on the writer and the flags.
  2. **The cleanup restores the `log` writer before slog.** The flags check fails, because `slog.SetDefault(prev)` with a non-default `prev` clears them again. That holds only when `prev`'s handler is not slog's own, so the exact-restore test also runs once from a baseline with a non-default handler.
  3. **The `t.Setenv` guard is removed:** the parallel test fails, with no panic.
- **Lint:** `golangci-lint run --allow-parallel-runners ./internal/testutil/...`.
- **Dependencies:** `go list -deps ./internal/testutil/defaultlog` shows only the standard library besides itself.

BEFORE marking this phase complete: review the tests against `dev/testing-pitfalls.md`, and run them to green. If an assertion races or flakes, fix the synchronization, never the assertion.

After this group: one review pass from the adopters' side. Check that each row of the site table can use `Preserve` or `Replace` with the same observable test behaviour, apart from the nvd parent's required change, and that `captureWarnings` in epss maps onto `Replace` with its handler options.
