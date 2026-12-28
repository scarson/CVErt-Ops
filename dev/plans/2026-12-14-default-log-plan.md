# Default logger replacement Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** One correct way for tests to replace the process-wide default logger and restore it. It must restore the standard `log` package's writer, flags and prefix as well as slog, and refuse a parallel test. It lives in a standard-library-only package that in-package feed adapter tests can import, and `testutil.CaptureDefaultLog` uses it.

**Architecture:** New package `internal/testutil/defaultlog`, which imports only the standard library:
- **`Preserve(t)`** snapshots `slog.Default()`, `log.Writer()`, `log.Flags()` and `log.Prefix()`, and restores all four at cleanup. It calls `t.Setenv`, so the testing package refuses a parallel caller.
- **`Replace(t, handler)`** is `Preserve` followed by `slog.SetDefault(slog.New(handler))`.

`testutil.CaptureDefaultLog` keeps its API, and calls `defaultlog.Replace` with its own handler.

**Tech Stack:** Go 1.27.5, standard library only for the new package.

**Context:**
- **The defect.** The test-suite audit of 2026-12-14 found it in `internal/api`: the api session showed `TestMCPHTTP` printing 79 server lines alone, and 0 when run after a test that swapped the logger by hand.
  - `slog.SetDefault` with a handler other than slog's own default also redirects the standard `log` package to that handler and clears its flags.
  - Restoring slog's default afterwards does not undo that. slog's default handler writes through the `log` package, so every later default-logger line in the binary goes to the swapped-in handler's discarded buffer.
  - `internal/testutil/logcapture.go:84-90` already restores the `log` package.
- **The work.** The orchestrator assigned this as an infra helper unit at 15:05 UTC, after unit 6 (PR #453).
- **Out of scope:** converting the 13 remaining hand-made sites (the 14th, in `internal/api`, is fixed in PR #455). The feed sites go to `store-data`; config and `cmd/cvert-ops` go to `alert-notify`.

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

**Plan review:** ✅ COMPLETED 2026-12-14 — 2 rounds, terminating round independent (Astra, gpt-6.3-astra, `codex-collab` session `cvert-testaudit-infra` turns 40 and 41). Round 1: 2 blocking findings (a restore-order break that would not fail as predicted, and a directly deferred recover that does not recover), 4 should-fix and 3 nits, all applied with the orchestrator's three points. Round 2: all 9 resolved. Its one blocker, a prefix break that the exact-restore tests could not catch, was applied by changing the prefix in both, together with the nvd warning assertions kept, the citation range, the `Replace` wording, and one serial parent per refusal case. The api site is now recorded as fixed in PR #455, leaving 13 sites.
**Overall:** Shipped: PR #457 merged at `e11086a6` on 2026-12-14T15:30Z with every CI job passing; phase 1's work commit is `f8d58214`. Branch `claude/test-audit-default-log` cut from `origin/dev` at `90bd6af3`. The orchestrator approved the design at 15:15 UTC, with three points, all applied here with plan review round 1:
- `CaptureDefaultLog` unchanged for its callers;
- `log.Prefix` snapshotted too, with the Go source cited once;
- the nvd note for adopters.

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 1 — The package, its tests, and CaptureDefaultLog on top | ✅ Shipped | `f8d58214` (merge `e11086a6`) | 18 cases green under race and shuffle; callers SAME in 5 packages; 4 breaks red |

### Deviations
- _None yet._

### Discoveries
- The first runs of breaks 1 and 3 did not compile: deleting restore lines left the snapshot variables unused. They were rerun with each call replaced by `_ = var` (`dev/implementation-log/2026-12-14T1520Z-default-log.md`).

## The 14 sites, and who can import what

These were read on `origin/dev` at `90bd6af3`, 2026-12-14. No site restores the `log` package, so every one has the defect. 13 remain to convert, in 7 files: the api site is fixed separately in PR #455.

| Site | Package of the test | Can it import `testutil`? | Parallel? | Uses | Converted by |
|---|---|---|---|---|---|
| `cmd/cvert-ops/encryption_sentinel_test.go:226-233` | `main` (already imports `testutil`) | yes | no | `Preserve`. The code under test replaces the logger itself (`cmd/cvert-ops/main.go:113-114,389-390`). Keep the test's own `logLevel` restore | alert-notify |
| `internal/config/reloadable_test.go:137-138` | `config` | yes | no | `Replace` | alert-notify |
| `internal/feed/generic/adapter_test.go:161-162`, `:832-833` | `generic` | yes | no | `Replace` | store-data |
| `internal/feed/epss/adapter_test.go:210-211`, the helper `captureWarnings` | `epss` | **no** | no | `Replace` | store-data |
| `internal/feed/ghsa/adapter_test.go:1369-1370`, `:1416-1417` | `ghsa` | **no** | no | `Replace` | store-data |
| `internal/feed/kev/adapter_test.go:746`, `:784`, `:847`, `:1317` | `kev` | **no** | no | `Replace` | store-data |
| `internal/feed/nvd/adapter_test.go:491-492`, `:573-574` | `nvd` | **no** | **yes**: see the note below | `Replace` | store-data |
| `internal/api/mcp_transport_test.go:716-720`, in serial `TestMCPTransport` (`:173`) | `api` | yes | no | `Replace` or `CaptureDefaultLog` | already fixed by the api session with `testutil.CaptureDefaultLog`, in PR #455; not to convert |

**Why four packages cannot import `testutil`.** `go list -deps ./internal/testutil` includes `internal/feed/{epss,ghsa,kev,nvd}`, through `seedcorpus.go:24-31`, so an in-package test of one of them importing `testutil` would close a cycle. The list contains none of `internal/config`, `internal/feed/generic`, `internal/api` or `cmd/cvert-ops`; the one "config" in it is `testcontainers-go`'s own internal package.

**Notes for the adopters** (store-data, alert-notify and the MCP work):
- **nvd: `Replace` will be refused, and that is intended.**
  - The two subtests at `internal/feed/nvd/adapter_test.go:486-492` and `:568-574` are not parallel, but their parent `TestParseNVDResponse` calls `t.Parallel()` (`:354-355`).
  - `t.Setenv` checks every ancestor (Go 1.27.5 `src/testing/testing.go:1986-1998`), so `Replace` panics there.
  - The adopter must make the parent serial, or move those subtests into a serial test of their own. Either way, both subtests must keep their warning assertions (`internal/feed/nvd/adapter_test.go:532-534,607-609`).
  - Today those subtests change a global while other tests run.
- **epss: `captureWarnings` has more callers than its own file.** It is exported as `epss.CaptureWarnings` by `internal/feed/epss/export_test.go:5-6`. There are four calls in `internal/feed/epss/apply_batch_integration_test.go:29,116,145,291`, and the first, inside `applyFile`, is itself called at `:176,205,218,263`. All are serial. The adopter must keep the export, the returned buffer and the `LevelWarn` option: `applyFile` treats any captured warning as a failed batch (`:23-35`).
- **`cmd/cvert-ops`:** `Preserve` replaces only the slog and `log` restore. The `logLevel` restore beside it stays.

## Why a package, not 14 inline restores

A correct inline restore is five or more lines:
- snapshot `slog.Default()`, `log.Writer()`, `log.Flags()` and `log.Prefix()`;
- `t.Setenv` as the parallel guard;
- restore all four in `t.Cleanup`, slog first.

All 14 hand-written copies (13 plus the api one PR #455 fixes) on `dev` restore slog only. One implementation, which `CaptureDefaultLog` also uses, removes the duplicate in `testutil`. A leaf is needed because four of the packages cannot import `testutil`. It sits beside `internal/testutil/reroute`, for the same reason.

## Design

`internal/testutil/defaultlog/defaultlog.go`, with ABOUTME lines. The package comment states the mechanism once, with the Go 1.27.5 sources:

```go
// Package defaultlog replaces the process-wide default slog logger for one
// test and restores it, together with the standard log package.
//
// slog.SetDefault with a handler other than slog's own points the standard
// log package at that handler and clears its flags (log/slog/logger.go:62-75,
// handlerWriter at :85). slog's own default handler writes through the log
// package's current output (log/slog/handler.go:114). So a test that installs
// its own handler and then restores only slog.Default leaves the log package,
// and every later line from slog's default handler, going to that handler.
// Preserve snapshots and restores the slog default together with the log
// package's writer, flags and prefix (log/log.go:364-393).
//
// It imports only the standard library, so the in-package tests of packages
// that internal/testutil imports can use it.
package defaultlog

// Preserve snapshots, now, slog.Default(), log.Writer(), log.Flags() and
// log.Prefix(), and restores all four when t ends: slog.SetDefault first,
// because with a non-default handler it resets the log writer and flags, then
// log.SetOutput, log.SetFlags and log.SetPrefix. Use it when the code under
// test replaces the default logger itself.
//
// The default logger is shared by every test in the binary, so Preserve
// refuses a parallel test: it calls t.Setenv, which panics in a test that
// called t.Parallel, or whose ancestor did, and makes a later t.Parallel
// panic. Each call makes its own check and registers its own cleanup; the
// variable is read by nothing.
func Preserve(t testing.TB)

// Replace calls Preserve, then makes handler the default slog logger's
// handler until t ends. Unless handler is slog's own default handler, that also
// points the log package at handler, which the restore undoes.
func Replace(t testing.TB, handler slog.Handler)
```

**Implementation:**
- **`Preserve`:**
  1. `t.Helper()`.
  2. `t.Setenv("CVERT_OPS_TEST_REPLACES_DEFAULT_LOGGER", "1")`, the name `CaptureDefaultLog` uses today.
  3. Snapshot `prev, w, f, p := slog.Default(), log.Writer(), log.Flags(), log.Prefix()`.
  4. `t.Cleanup(func(){ slog.SetDefault(prev); log.SetOutput(w); log.SetFlags(f); log.SetPrefix(p) })`.
- **`Replace`:** `t.Helper()`, `Preserve(t)`, then `slog.SetDefault(slog.New(handler))`.

**Nesting.** Each call snapshots the state just before it, and cleanups run in reverse order, so nested calls unwind correctly. A test calling both `CaptureDefaultLog` and `Replace` is fine.

**`internal/testutil/logcapture.go`:**
- `CaptureDefaultLog` keeps its signature, its handler construction, the `CapturedLog` type, `JSONRecords`, `Reset` and the format switch.
- Its `t.Setenv`, snapshot and cleanup are replaced by `defaultlog.Replace(t, logpkg.NewHandler(handler))`, after the format switch.
- Its doc comment's paragraph on the `log` package points to `defaultlog` for the restore.

**One ordering change, for an unsupported call only.** An unknown `LogFormat` now fails at the format switch before the parallel check, where today the check comes first. Valid callers see no change.

## Phase 1 — The package, its tests, and CaptureDefaultLog on top

**Execution Status:** ✅ SHIPPED at `f8d58214` on 2026-12-14 (PR #457 merged at `e11086a6`)

### Task 1.1: Tests first, then the package

BEFORE starting work:
1. Invoke /superpowers:test-driven-development
2. Read `dev/testing-pitfalls.md`

**Files:**
- Create: `internal/testutil/defaultlog/defaultlog.go`
- Create: `internal/testutil/defaultlog/defaultlog_test.go`, in package `defaultlog_test`. It needs no database and imports only the standard library and `defaultlog`.

**Order independence.** The test file declares `var initialDefault = slog.Default()` at package level. That is slog's own default logger, captured at package initialization before any test runs. Every behaviour test is serial, except the refusal tests, which are named below. Each runs under an outer `defaultlog.Preserve(t)`, so it leaves nothing behind, and first sets an explicit baseline. The tests use two baselines:
- **The built-in baseline:** `slog.SetDefault(initialDefault)`, which leaves the `log` package alone because its handler is slog's own; then `log.SetOutput(&real)`, with `real` a buffer standing in for the real output; `log.SetFlags(log.LstdFlags|log.Lshortfile)`; and `log.SetPrefix("base: ")`.
- **The custom baseline:** first `slog.SetDefault(slog.New(slog.NewTextHandler(&outer, nil)))`, which redirects the `log` package; then, independently, `log.SetOutput(&real)`, the same nonzero flags, and the prefix. Then snapshot the complete state: the logger pointer, the writer, the flags and the prefix.

**Tests,** using distinct markers that do not overlap: `M-INSIDE`, `M-SLOG-AFTER` and `M-LOG-AFTER`.
- **A later default-logger line reaches the real output.** This is the test that matters.
  1. From the built-in baseline, a subtest calls `Replace(t, slog.NewTextHandler(&capture, nil))` and logs `slog.Info("M-INSIDE")`.
  2. After the subtest, so after its cleanup, log `slog.Info("M-SLOG-AFTER")` and `log.Print("M-LOG-AFTER")`.
  3. `real` must contain `M-SLOG-AFTER` and `M-LOG-AFTER`, and not `M-INSIDE`. `capture` must contain `M-INSIDE`, and neither after-marker.
- **Exact restore from the built-in baseline.** After a subtest that calls `Replace` and then `log.SetPrefix("changed: ")`, so the prefix restore is exercised through `Replace` too:
  - `slog.Default()` is `initialDefault` (pointer equality);
  - `log.Writer()` is `&real`;
  - the flags and prefix equal the baseline.
- **Exact restore from the custom baseline.** The same check after a subtest calling `Replace` and then `log.SetPrefix("changed: ")`: the logger pointer, writer, flags and prefix equal the snapshot. With a non-default previous handler, restoring slog sets the `log` writer and flags again, so this case is what shows the restore order.
- **`Preserve` restores what the code under test replaced.**
  1. From the built-in baseline, a subtest calls `Preserve(t)`, then does what the serve and worker commands do: `slog.SetDefault(slog.New(slog.NewJSONHandler(&other, nil)))` and `log.SetPrefix("cmd: ")`.
  2. Afterwards all four are restored, and `slog.Info("M-SLOG-AFTER")` reaches `real` and not `other`.
- **Nested replacements unwind in order.**
  1. From the custom baseline, subtest A calls `Replace` with handler A.
  2. Inside A, subtest B calls `Replace` with handler B.
  3. After B returns, inside A, the default logger's handler is A's (a marker reaches A's buffer), and the writer, flags and prefix are those `Replace(A)` produced.
  4. After A returns, the custom-baseline snapshot is restored exactly.
- **Parallel refusal.** These are the only parallel tests. Each case has its own serial parent, so that under break 4 sibling cases cannot replace the global at the same time. Its assertion runs inside the child: a parent's assertion after `t.Run` would run before a parallel child resumes. Recovery uses a deferred closure that calls `recover()` itself and reports an error when there is no panic, or when the panic does not mention `t.Parallel`. A directly deferred `recover()` would not recover (Go 1.27.5 `src/runtime/panic.go:1118-1134`).
  - **`Replace` after `t.Parallel`:** the child calls `t.Parallel()`, then installs the recovering closure, then calls `Replace`, which must panic.
  - **`t.Parallel` after `Preserve`:** the child calls `Preserve(t)`, installs the closure, then calls `t.Parallel()`, which must panic.
  - **The nvd shape:** a parallel child calls `t.Parallel()`. Its serial grandchild installs the closure and calls `Replace`, which must panic because an ancestor is parallel.

Write the tests, run them red (undefined `defaultlog`), implement, and run them green.

### Task 1.2: CaptureDefaultLog on top

**Files:** Modify `internal/testutil/logcapture.go`, `CaptureDefaultLog` only, as in Design.

### Task 1.3: Evidence

- **Package tests:** the package needs no database, so they run whole, with `-race`. Also run them with `-shuffle=on`, twice, to show they do not depend on order.
- **`CaptureDefaultLog` callers, unchanged in behaviour.** `testutil` has no test of its own for `CaptureDefaultLog`, so the evidence is its callers. This named set runs before and after, compared with `diff-cases`, which must report SAME:
  - `internal/worker` `TestRunStaleRecovery_ErrorContinues`;
  - `internal/merge` `TestIngest_LongPackageNameIsLeftOut`;
  - `internal/secure` `TestSecurityEventWriter_WritesEvent`, which uses custom handler options;
  - `internal/api` `TestResendVerification_LogRecordNamesCaller` and `TestMFAChallenge_LogRecordNamesCaller` (JSON), and `TestChannelTest_Webhook_FailureLogsMaskedURL` (text, `internal/api/channel_test_notification_test.go:83-84`);
  - `cmd/cvert-ops` `TestRunMigrate_RunsWithoutEncryptionKey`.
- **Breaks:**
  1. **`Preserve` restores slog only,** dropping the `log` writer, flags and prefix. The later-line test fails, because `M-SLOG-AFTER` and `M-LOG-AFTER` land in `capture`, and both exact-restore tests fail.
  2. **The `log` writer and flags are restored before slog.** The custom-baseline exact-restore test fails on the writer, because restoring a non-default slog logger last installs a fresh `handlerWriter`.
  3. **The prefix is not restored:** the `Preserve` test and both exact-restore tests fail on the prefix, since each changes it after `Replace` or `Preserve`.
  4. **The `t.Setenv` guard is removed:** all three refusal tests fail, with no panic.
- **Lint:** `golangci-lint run --allow-parallel-runners ./internal/testutil/...`.
- **Dependencies:** `go list -deps ./internal/testutil/defaultlog` lists only standard-library packages besides itself.

BEFORE marking this phase complete: review the tests against `dev/testing-pitfalls.md`, and run them to green. If an assertion races or flakes, fix the synchronization, never the assertion.

After this group: one review pass from the adopters' side. Check that each row of the site table can use `Preserve` or `Replace` with the same observable test behaviour, apart from the nvd parent's required change, and that the notes cover epss's export and `cmd/cvert-ops`' `logLevel`.
