# Small-package tests assert their logs and skip their waits

> **Date:** 2026-12-14
> **Branch:** `claude/test-audit-small`
> **Plan:** `dev/plans/2026-12-14-test-audit-memlimit-worker-check-small.md`, Phase 4 (test-suite audit findings AN-40, AN-51, AN-53, AN-54)

## What was built

| Test | File | Change |
|---|---|---|
| `TestAutoMigrate_InvalidURL_ReturnsError` | `cmd/cvert-ops/auto_migrate_test.go` | Dials a closed loopback port instead of resolving the host name `invalid` (5.5 s); also asserts the error is the failed ping |
| 14 retention runner tests | `internal/retention/runner_test.go`, `runner_bugfix_test.go`, new `runner_log_test.go` | Each `Runner` logs JSON to its own buffer (`newTestRunner`). A WARN or ERROR record whose message the test does not name fails the test |
| `TestRunner_MaxRuntime` | `internal/retention/runner_test.go` | Asserts a WARN "retention max runtime reached, stopping" for every global table |
| `TestRunner_ErrorIsolation` | `internal/retention/runner_test.go` | Asserts the ERROR "retention cleanup error" names `cve_raw_payloads` alone |
| `TestRunnerRun_ReturnsCancelledContextError` | `internal/retention/runner_bugfix_test.go` | Asserts a WARN "retention context cancelled" for every global table, in order |
| `TestWriter_NonBlocking` | `internal/audit/writer_test.go` | Proves `Log` returns while its insert waits on a locked `audit_log`, within 10 s. It then drops the table and asserts the one ERROR "audit log insert" record (entity type `test`, action `create`) and no other record |
| `TestEventRateLimiter_TTLEviction` | `internal/secure/ratelimit_test.go` | Runs in a `synctest` bubble. Asserts 1,000 buckets before eviction and 0 after. The old bound was at most 100 remaining |
| `TestResolveLimit_TierDefault` | `internal/ai/quota_test.go` | One parallel subtest per tier, named `tier="..."` |

## Key implementation decisions

- **Levels are asserted with messages.** `loggedTables` takes the level and fails on a record with the expected message at any other level.
- **No production change.** Every logger is passed to an existing constructor.

## Gotchas discovered

- The planned break "retention logs a failed table at Warn instead of Error" first passed: `loggedTables` matched only on the message, and the cleanup check accepts both levels. Fixed in `f90109b3`, after which the break went red.

## Quality checks

Logs are in `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\runs\alert-notify\`. Before-runs were on dev `888a6e47`.

| Package | Before | After |
|---|---|---|
| `internal/retention` (14 tests) | PASS, 7.92 s (`...083846Z-small-before-ret`) | PASS, 6.37 s (`...084541Z-small-after2-ret`) |
| `internal/audit` | PASS, 10.99 s (`...083857Z-small-before-audit`) | PASS, 9.32 s (`...084130Z-small-after-audit`) |
| `cmd/cvert-ops` | PASS, 5.73 s (`...083914Z-small-before-cmd`) | PASS, 0.33 s (`...084217Z-small-after-cmd`) |
| `internal/secure` | PASS, 0.82 s (`...083926Z-small-before-secure`) | PASS, 0.21 s (`...084221Z-small-after-secure`) |
| `internal/ai` | PASS, 1 case (`...083939Z-small-before-ai`) | PASS, 6 cases (`...084223Z-small-after-ai`) |

Retention and audit time is mostly the shared container start, which varies between runs.

- **diff-cases:** SAME for retention, audit, `cmd/cvert-ops` and secure. For ai, 5 subtests were added and nothing was removed.
- **`--race --count 3`:** audit, secure and retention all PASS (`...084234Z`, `...084251Z`, `...084255Z-small-race3-*`).
- **Break tests,** each restored with `git checkout`:
  - (a) `autoMigrate` returns nil on a failed ping: red, "expected error".
  - (a2) the ping skipped: red on the new `ping` assertion, because the error comes from the lock statement instead.
  - (b) `Writer.Log` inserts synchronously: red after the 10 s bound, "Log did not return while its insert was blocked".
  - (c) a failed table logged at Warn: red after `f90109b3`.
  - (d) `evict` skips every second key: red, 250 buckets left.
- **golangci-lint** `--allow-parallel-runners` on the five packages: 0 issues.
